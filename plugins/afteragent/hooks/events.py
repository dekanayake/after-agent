"""Local AfterAgent recorder and review list for macOS and Linux."""
import argparse
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import sys
import tempfile
import time
import stat
import uuid
from contextlib import contextmanager

ROOT = Path.home() / '.afteragent'
# This file is the whole CLI, so the path works from any folder and any install.
CLI = 'python3 '+shlex.quote(str(Path(__file__).resolve()))
EVENTS = ('SessionStart','PostToolUse','Stop','SessionEnd')

def load(name, default):
    p = ROOT / name
    if p.is_symlink():
        raise ValueError('unsafe path')
    if not p.exists():
        return default
    data = json.loads(p.read_text(encoding='utf8'))
    if type(data) is not type(default):
        raise ValueError('invalid file format')
    return data

def save(name, data):
    path = ROOT / name
    if path.is_symlink():
        raise ValueError('unsafe destination')
    fd, temp = tempfile.mkstemp(dir=ROOT, prefix='.update-')
    try:
        with os.fdopen(fd,'w',encoding='utf8') as out:
            json.dump(data,out,indent=2)
            out.write('\n')
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp,path)
        directory=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try: os.fsync(directory)
        finally: os.close(directory)
    finally:
        Path(temp).unlink(missing_ok=True)

def summarize(event, now):
    kind = event.get('hook_event_name')
    session = event.get('session_id')
    if kind not in EVENTS or not isinstance(session,str) or not 0<len(session)<=512:
        raise ValueError('unsupported input')
    category = '-'
    if kind == 'PostToolUse':
        tool = event.get('tool_name','')
        if tool in ('Bash','shell','exec_command'): category='shell'
        elif tool in ('Write','Edit','apply_patch'): category='edit'
        elif isinstance(tool,str) and tool.startswith('mcp__'): category='mcp'
        else: category='other'
    return dict(ts=now,session=hashlib.sha256(session.encode()).hexdigest(),
                event=kind,category=category)

def duration(s):
    match=re.fullmatch(r'([1-9][0-9]{0,4})([mhd])',s)
    if not match: raise argparse.ArgumentTypeError('use a duration like 30m, 24h or 7d')
    return int(match[1])*{'m':60,'h':3600,'d':86400}[match[2]]

def label(s):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,199}',s):
        raise argparse.ArgumentTypeError('use a short resource or task identifier without spaces')
    return s

def stamp(ts):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime(ts))

def state(leases, now):
    if not leases or any(x is None for x in leases.values()):
        return 'KEEP'
    if not all(type(x) is int and x>0 for x in leases.values()):
        raise ValueError('invalid lease')
    return 'REVIEW' if max(leases.values())<=now else 'ACTIVE'

@contextmanager
def locked():
    fd=os.open(ROOT/'.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)

# Resource history is separate from the bounded, high-volume hook timeline.
# All *_locked operations, including logging, run under the same local flock.
def digest(data):
    return hashlib.sha256(json.dumps(data,sort_keys=True,separators=(',',':')).encode()).hexdigest()

def audit_log():
    try: return verified_log()
    except (ValueError,KeyError,TypeError) as e:
        raise ValueError('History file audit.json is damaged ('+str(e)+'). Inspect it, then run: '+CLI+' repair-audit') from e

def verified_log():
    log=load('audit.json',{'entries':[],'head':'start'})
    prev='start'
    for seq,e in enumerate(log['entries'],1):
        if e['seq']!=seq or e['prev']!=prev or e['digest']!=digest({k:v for k,v in e.items() if k!='digest'}):
            raise ValueError('History verification failed at record '+str(seq))
        prev=e['digest']
    if prev!=log['head']: raise ValueError('History head mismatch')
    return log

def append_entry(log,action,name,outcome,**details):
    e=dict(seq=len(log['entries'])+1,at=stamp(time.time()),uid=os.getuid(),
           action=action,resource=name,outcome=outcome,details=details,prev=log['head'])
    e['digest']=digest(e)
    log['head']=e['digest']
    log['entries'].append(e)

def audit_locked(action,name,outcome,**details):
    log=audit_log()
    append_entry(log,action,name,outcome,**details)
    save('audit.json',log)

def note(action,name,outcome,**details):
    with locked(): audit_locked(action,name,outcome,**details)

def show_history(args):
    with locked(): log=audit_log()
    entries=[e for e in log['entries'] if not args.resource or e['resource']==args.resource]
    if args.json:
        print(json.dumps(entries,indent=2))
        return
    print('History verified locally |',len(entries),'entries')
    for e in entries:
        print(e['seq'],e['at'],'uid='+str(e['uid']),e['action'],e['resource'],e['outcome'],
              json.dumps(e['details'],sort_keys=True))

MAX_COPY=8*1024*1024

def read_bound(f):
    if f['identity'][2]>MAX_COPY: raise ValueError('Recovery supports files up to 8 MiB')
    if snapshot(f['path'])!=f: raise ValueError('File changed since registration')
    with parent_fd(f['path']) as (folder,leaf):
        fd=os.open(leaf,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=folder)
        with os.fdopen(fd,'rb') as stream:
            st=os.fstat(fd)
            if identity(st)!=f['identity'] or st.st_ctime_ns!=f['change']:
                raise ValueError('Unexpected file identity')
            data=stream.read(MAX_COPY+1)
    if len(data)!=f['identity'][2] or snapshot(f['path'])!=f:
        raise ValueError('File changed while reading')
    return data

def copy_name(token):
    if not re.fullmatch('[0-9a-f]{32}',token): raise ValueError('Invalid recovery ID')
    return 'recovery-'+token+'.json'

def read_copy(token,verify_log=True):
    doc=load(copy_name(token),{})
    if not doc: raise ValueError('Recovery point unavailable')
    raw=base64.b64decode(doc['content'],validate=True)
    meta=doc['meta']
    if (meta['id']!=token or len(raw)!=meta['size'] or len(raw)>MAX_COPY
            or hashlib.sha256(raw).hexdigest()!=meta['sha256']):
        raise ValueError('Recovery copy failed verification')
    if verify_log and not any(e['action']=='checkpoint' and e['outcome']=='verified'
            and e['details'].get('metadata_digest')==digest(meta)
            for e in audit_log()['entries']):
        raise ValueError('Recovery metadata differs from audit record')
    return meta,raw

def checkpoint_locked(name,r,rows):
    f=r['file']
    if not f: raise ValueError('Bind a local file before enabling recovery')
    raw=read_bound(f)
    token=uuid.uuid4().hex
    meta=dict(id=token,name=name,created=stamp(time.time()),size=len(raw),
              sha256=hashlib.sha256(raw).hexdigest(),entry={k:v for k,v in r.items() if k!='backup'},
              providers={k:rows[k].get('binding',rows[k]['revision']) for k in r['needs']})
    save(copy_name(token),dict(meta=meta,content=base64.b64encode(raw).decode('ascii')))
    check,payload=read_copy(token,False)
    if check!=meta or payload!=raw: raise ValueError('Recovery copy failed readback')
    audit_locked('checkpoint',name,'verified',recovery_id=token,metadata_digest=digest(meta),size=len(raw))
    r['backup']=token
    print('Verified recovery ID:',token)

def protect(name):
    rows=readrows()
    r=find(rows,name)
    if not r['file']: raise ValueError('Only bound files can be protected')
    print('Save an unencrypted local recovery copy of',ascii(r['file']['path']),'until explicitly purged.')
    if question('Type PROTECT '+name+' to continue:')!='PROTECT '+name:
        note('protect',name,'declined')
        return
    with locked():
        current=registry()
        if current!=rows: raise ValueError('Registry changed. Inspect it again.')
        audit_locked('protect',name,'approved')
        touch(r)
        checkpoint_locked(name,r,rows)
        write(rows)
        audit_locked('protect',name,'completed',recovery_id=r['backup'])

def refresh(name):
    # Accept the current version of the file at the registered path. The path never changes.
    rows=readrows()
    r=find(rows,name)
    if not r['file']: raise ValueError('Label only. There is no file to refresh.')
    old=r['file']
    path=old['path']
    try: new=snapshot(path)
    except FileNotFoundError: raise ValueError('File is missing. Use backups and rerun if a recovery copy exists.')
    if new==old:
        print('No change since registration.')
        return
    for k,v in rows.items():
        if k!=name and v['file'] and v['file']['identity'][:2]==new['identity'][:2]:
            raise ValueError('File already tracked as '+k)
    print('Exact file:',ascii(path))
    for title,f in (('Registered',old),('Now',new)):
        print(title+':',f['identity'][2],'bytes | modified',stamp(f['identity'][3]//10**9),'| inode',f['identity'][1])
    if new['identity'][:2]!=old['identity'][:2]:
        print('This is a different file at the same path. Some editors do this on every save. Check it is yours.')
    print('Accepting it means a later approved deletion removes this version.')
    if r.get('backup'):
        print('A new unencrypted recovery copy will be saved. The older copy stays until purged.')
    if question('Type REFRESH '+name+' to continue:')!='REFRESH '+name:
        note('refresh',name,'declined')
        return
    with locked():
        if registry()!=rows or snapshot(path)!=new: raise ValueError('State changed. Inspect and retry.')
        audit_locked('refresh',name,'approved')
        r['file']=new
        touch(r)
        if r.get('backup'): checkpoint_locked(name,r,rows)
        write(rows)
        audit_locked('refresh',name,'completed',recovery_id=r.get('backup'))
    print('Now tracking the current version of',name)

def verify_before_delete(name,r,rows):
    if not r.get('backup'): return
    meta,raw=read_copy(r['backup'])
    if meta['name']!=name or meta['entry']['file']['path']!=r['file']['path'] or read_bound(r['file'])!=raw:
        raise ValueError('Recovery copy does not match target')
    # Preserve current lease and dependency metadata when it changed after registration.
    if meta['entry']!={k:v for k,v in r.items() if k!='backup'} or meta['providers']!={k:rows[k].get('binding',rows[k]['revision']) for k in r['needs']}:
        checkpoint_locked(name,r,rows)

def backups():
    with locked():
        for p in sorted(ROOT.glob('recovery-*.json')):
            token=p.stem[9:]
            try:
                meta,_=read_copy(token)
                print(token,meta['created'],meta['name'],meta['size'],'bytes',ascii(meta['entry']['file']['path']))
            except Exception:
                print('UNVERIFIED',ascii(p.name))

def copies_locked():
    # Verified copies, oldest first in the order the history recorded them.
    order={e['details'].get('recovery_id'):e['seq'] for e in audit_log()['entries'] if e['action']=='checkpoint'}
    found=[]
    for p in ROOT.glob('recovery-*.json'):
        try: found.append(read_copy(p.stem[9:])[0])
        except Exception: pass
    return sorted(found,key=lambda m:order[m['id']])

def superseded_locked(name):
    copies=[m for m in copies_locked() if m['name']==name]
    active=registry().get(name,{}).get('backup')
    if active: keep=next((m for m in copies if m['id']==active),None)
    else: keep=copies[-1] if copies else None
    if not keep:
        raise ValueError('No verified current copy to keep for '+name+'. Nothing purged.')
    path=keep['entry']['file']['path']
    return keep,[m for m in copies if m['id']!=keep['id'] and m['entry']['file']['path']==path]

def purge_old(name):
    with locked(): keep,old=superseded_locked(name)
    print('Keeping recovery point',keep['id'],keep['created'],keep['size'],'bytes')
    if not old:
        print('No older copies to purge.')
        return
    print('Permanently discard these older copies. They may hold different contents:')
    for m in old: print(' ',m['id'],m['created'],m['size'],'bytes')
    if question('Type PURGE OLD '+name+' to continue:')!='PURGE OLD '+name:
        note('purge',name,'declined')
        return
    with locked():
        if superseded_locked(name)!=(keep,old): raise ValueError('Recovery records changed. Start again.')
        for m in old:
            audit_locked('purge',name,'approved',recovery_id=m['id'])
            (ROOT/copy_name(m['id'])).unlink()
            audit_locked('purge',name,'completed',recovery_id=m['id'])
    print('Purged',len(old),'older copies.')

def purge(token):
    path=ROOT/copy_name(token)
    with locked():
        log=audit_log()
        if path.is_symlink() or not path.is_file(): raise ValueError('Recovery point unavailable')
        before=path.read_bytes()
        try: name=read_copy(token)[0]['name']
        except Exception:
            # Damaged copies must still be removable. Trust only the history for the name.
            name=next((e['resource'] for e in reversed(log['entries']) if e['action']=='checkpoint'
                       and e['details'].get('recovery_id')==token),'unknown')
            print('This copy failed verification and cannot be used for recovery.')
    print('Permanently discard recovery point',token,'for',name,'without removing the original file.')
    if question('Type PURGE '+token+' to continue:')!='PURGE '+token:
        note('purge',name,'declined',recovery_id=token)
        return
    with locked():
        if path.is_symlink() or path.read_bytes()!=before: raise ValueError('Recovery record changed')
        if any(r.get('backup')==token for r in registry().values()):
            raise ValueError('This recovery point is still protecting a tracked file. Use protect to replace it or untrack first.')
        audit_locked('purge',name,'approved',recovery_id=token)
        path.unlink()
        audit_locked('purge',name,'completed',recovery_id=token)

def repair_plan():
    path=ROOT/'audit.json'
    if path.is_symlink(): raise ValueError('audit.json is a symbolic link. Inspect and remove it yourself.')
    copies=sorted(ROOT.glob('recovery-*.json'))
    before=path.read_bytes() if path.exists() else None
    if before is None:
        if not copies: raise ValueError('No history to repair.')
    else:
        try: verified_log()
        except (ValueError,KeyError,TypeError): pass
        else: raise ValueError('History is intact. No repair needed.')
    # Use whatever is still readable only as evidence about the copies.
    known={}
    try:
        for e in json.loads(before)['entries']:
            if e['action']=='checkpoint': known[e['details']['recovery_id']]=e['details']['metadata_digest']
    except (ValueError,KeyError,TypeError): pass
    adopt=[]
    refused=[]
    for p in copies:
        token=p.stem[9:]
        try:
            meta,_=read_copy(token,False)
            label(meta['name'])
            if known.get(token,digest(meta))!=digest(meta): raise ValueError('Differs from history')
            adopt.append((meta,token in known))
        except Exception: refused.append(p.name)
    return before,adopt,refused

def repair_audit():
    with locked(): plan_=repair_plan()
    before,adopt,refused=plan_
    print('Start a new history.','The damaged file is kept beside it for inspection.' if before is not None else 'The old one is missing.')
    print('Earlier events will no longer appear in audit. No tracked file is touched.')
    for meta,confirmed in adopt:
        print('Accept copy:',meta['id'],meta['name'],ascii(meta['entry']['file']['path']),
              '| matches old history' if confirmed else '| NOT CONFIRMED by old history. Check this path.')
    for name in refused: print('Leave unverified:',ascii(name))
    if question('Type REPAIR HISTORY to continue:')!='REPAIR HISTORY':
        print('No changes.')
        return
    with locked():
        if repair_plan()!=plan_: raise ValueError('State changed. Start again.')
        archive=None
        if before is not None:
            archive='audit-damaged-'+uuid.uuid4().hex+'.json'
            os.link(ROOT/'audit.json',ROOT/archive)
        log={'entries':[],'head':'start'}
        append_entry(log,'repair','*','completed',archive=archive,copies=len(adopt),refused=len(refused))
        for meta,confirmed in adopt:
            append_entry(log,'checkpoint',meta['name'],'verified',recovery_id=meta['id'],
                         metadata_digest=digest(meta),size=meta['size'],repaired=True,confirmed=confirmed)
        save('audit.json',log)
    print('New history started.','Damaged file: '+str(ROOT/archive) if archive else '')

def scan():
    with locked():
        rows=registry()
        for name,r in rows.items():
            f=r['file']
            token=r.get('backup')
            status='LABEL ONLY'
            recovery='no backup'
            if f:
                try:
                    status='PRESENT' if snapshot(f['path'])==f else 'CHANGED'
                except FileNotFoundError: status='MISSING'
                except (ValueError,OSError): status='UNVERIFIED'
            if token:
                try:
                    meta,raw=read_copy(token)
                    if meta['name']!=name or meta['entry']['file']['path']!=f['path']:
                        raise ValueError('Wrong backup')
                    if status=='PRESENT' and read_bound(f)!=raw: status='CHANGED'
                    recovery='verified '+token
                except Exception: recovery='UNVERIFIED BACKUP'
            print(name,'|',status,'|',recovery,'|',state(r['leases'],time.time()))
            if status in ('CHANGED','MISSING','UNVERIFIED') or recovery=='UNVERIFIED BACKUP':
                audit_locked('scan',name,status,recovery=recovery)
        audit_locked('scan','*','completed',tracked=len(rows))
        removed={}
        for e in audit_log()['entries']:
            action,key=e['action'],e['resource']
            if action=='delete' and e['outcome']=='completed': removed[key]=e['details'].get('recovery_id')
            if action=='recovery' and e['outcome']=='restored': removed.pop(key,None)
            if action=='purge' and e['outcome']=='completed' and removed.get(key)==e['details'].get('recovery_id'):
                removed[key]=None
        for name,token in removed.items():
            if name not in rows and token:
                try:
                    read_copy(token)
                    print(name,'| PREVIOUSLY DELETED | recovery ID',token)
                except Exception: print(name,'| PREVIOUSLY DELETED | UNVERIFIED BACKUP')
        # Newest copy per path for files that are gone but were not deleted here.
        tracked={r['file']['path'] for r in rows.values() if r['file']}
        newest={m['entry']['file']['path']:m for m in copies_locked()}
        shown={token for name,token in removed.items() if name not in rows}
        for path,m in newest.items():
            if path not in tracked and m['id'] not in shown and not os.path.lexists(path):
                print(m['name'],'| NOT TRACKED, FILE MISSING | recovery ID',m['id'])

def plan(meta,raw,rows):
    name=meta['name']
    saved=meta['entry']
    f=saved['file']
    path=f['path']
    live=rows.get(name)
    if live and (not live['file'] or live['file']['path']!=path or live.get('backup')!=meta['id']):
        raise ValueError('Name reused or a newer recovery point is active')
    if any(k!=name and v['file'] and v['file']['path']==path for k,v in rows.items()):
        raise ValueError('Another registration owns this path')
    status='missing'
    with parent_fd(path) as (d,leaf):
        st=os.fstat(d)
        if [st.st_dev,st.st_ino]!=f['folder']: raise ValueError('Original parent folder changed')
        try: os.stat(leaf,dir_fd=d,follow_symlinks=False)
        except FileNotFoundError: pass
        else:
            existing=snapshot(path)
            if live and existing==live['file'] and read_bound(live['file'])==raw:
                return 'present'
            # A previous attempt may have published the file and then lost the
            # registry write. Only reconcile a matching unfinished receipt.
            receipt=next((e for e in reversed(audit_log()['entries'])
                          if e['action']=='recovery' and e['outcome'] in ('published','restored')
                          and e['details'].get('recovery_id')==meta['id']),None)
            if (receipt and receipt['outcome']=='published'
                    and receipt['details']['identity_digest']==digest(existing)
                    and read_bound(existing)==raw):
                status='reconcile'
            else:
                raise ValueError('Path occupied. No file was overwritten.')
    for dep in (live or saved)['needs']:
        if dep not in rows: raise ValueError('Missing dependency: '+dep+'. Resolve it separately.')
        provider=rows[dep]
        if not live and meta['providers'].get(dep)!=provider.get('binding',provider['revision']):
            raise ValueError('Dependency changed: '+dep+'. Verify before proceeding.')
        if provider['file'] and snapshot(provider['file']['path'])!=provider['file']:
            raise ValueError('Cannot verify dependency '+dep)
    return status

def publish_copy(f,raw):
    # Atomic no-clobber publication in the original directory. A simultaneous
    # creation, including a symlink, makes link() fail rather than replace it.
    with parent_fd(f['path']) as (folder,leaf):
        st=os.fstat(folder)
        if [st.st_dev,st.st_ino]!=f['folder']: raise ValueError('Parent changed')
        tmp='.afteragent-restore-'+uuid.uuid4().hex
        fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=folder)
        try:
            with os.fdopen(fd,'wb') as out:
                out.write(raw)
                out.flush()
                os.fsync(out.fileno())
                st=os.fstat(out.fileno())
            os.link(tmp,leaf,src_dir_fd=folder,dst_dir_fd=folder,follow_symlinks=False)
        finally: os.unlink(tmp,dir_fd=folder)
        os.fsync(folder)
    restored=snapshot(f['path'])
    if restored['identity'][:2]!=[st.st_dev,st.st_ino] or read_bound(restored)!=raw:
        raise ValueError('Destination verification failed. Inspect it before retrying.')
    return restored

def rerun(token,dry_run):
    with locked():
        meta,raw=read_copy(token)
        rows=registry()
        name=meta['name']
        audit_locked('recovery',name,'requested',recovery_id=token,dry_run=dry_run)
        status=plan(meta,raw,rows)
    f=meta['entry']['file']
    print(name,'|',ascii(f['path']),'|',meta['size'],'bytes | snapshot',meta['created'])
    print('Dependencies:',', '.join(rows.get(name,meta['entry'])['needs']) or 'none declared')
    if status=='present':
        note('recovery',name,'already present',recovery_id=token)
        print('Verified already present. No changes.')
        return
    if status=='reconcile':
        print('Verified a previously restored file. Repair tracking only and set a permanent hold.')
    else:
        print('Restore one file with owner-only read/write permissions and a permanent hold.')
    if dry_run:
        note('recovery',name,'preview',recovery_id=token)
        return
    if question('Type RESTORE '+name+' to confirm:')!='RESTORE '+name:
        note('recovery',name,'declined',recovery_id=token)
        return
    with locked():
        current=registry()
        if current!=rows or read_copy(token)[0]!=meta or plan(meta,raw,current)!=status:
            raise ValueError('State changed. Inspect and retry.')
        audit_locked('recovery',name,'approved',recovery_id=token)
        entry=current.get(name,meta['entry'])
        if status=='reconcile':
            entry['file']=snapshot(f['path'])
            if read_bound(entry['file'])!=raw: raise ValueError('File changed during recovery')
        else:
            entry['file']=publish_copy(f,raw)
            audit_locked('recovery',name,'published',recovery_id=token,identity_digest=digest(entry['file']))
        entry['backup']=token
        entry['leases']['recovery-'+token]=None
        touch(entry)
        current[name]=entry
        write(current)
        audit_locked('recovery',name,'restored',recovery_id=token)
    print('Restored and verified',name,'| retained permanently')



def new_entry():
    return dict(binding=uuid.uuid4().hex,leases={},needs=[],file=None,added=int(time.time()),note='',revision=uuid.uuid4().hex)

def registry():
    raw=load('resources.json',{})
    if raw.get('format')==3:
        rows=raw['items']
    else:
        # v0.2 labels are retained, never interpreted as file paths.
        rows={name:dict(new_entry(),leases=leases,added=0,revision='legacy',binding='legacy-'+digest(name))
              for name,leases in raw.items()}
    for name,r in rows.items():
        label(name)
        assert_valid = (type(r['leases']) is dict and r['leases'] and type(r['needs']) is list
                        and all(k in rows and k!=name for k in r['needs'])
                        and isinstance(r['revision'],str) and isinstance(r['note'],str))
        if not assert_valid: raise ValueError('Invalid resource or dependency record')
        for key,v in r['leases'].items():
            label(key)
            if v is not None and (type(v)!=int or v<=0): raise ValueError('Invalid expiry')
    return rows

def write(rows):
    save('resources.json',dict(format=3,items=rows))

def touch(r):
    r['revision']=uuid.uuid4().hex

def readrows():
    with locked(): return registry()

def find(rows,name):
    if name not in rows: raise ValueError('Unknown resource: '+name)
    return rows[name]

def question(prompt):
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ValueError('Open a local interactive terminal to answer. No piped approvals.')
    return input(prompt+' ').strip()

def choice(prompt, options, default=''):
    while True:
        answer=question(prompt).lower() or default
        if answer in options: return answer
        print('Choose one of:',', '.join(options))

def ask_duration():
    while True:
        try: return duration(question('How long? Examples: 30m, 24h, 7d'))
        except argparse.ArgumentTypeError as e: print(e)

def incoming(rows,name):
    return sorted(k for k,v in rows.items() if name in v['needs'])

def identity(st):
    if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_uid!=os.getuid():
        raise ValueError('Requires a regular, single-link file owned by this user')
    return [st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_mode,st.st_uid]

@contextmanager
def parent_fd(path):
    p=Path(path)
    if not p.is_absolute() or '..' in p.parts or not p.name or not str(p).isprintable():
        raise ValueError('Use a plain absolute filename')
    if p.is_relative_to(ROOT.resolve()): raise ValueError('Internal storage is protected')
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
    # Compare identities too: on case-insensitive volumes (the macOS default)
    # ~/.AFTERAGENT is the same folder but a different string.
    private=ROOT.stat() if ROOT.exists() else None
    fd=os.open('/',flags)
    try:
        for directory in p.parts[1:-1]:
            child=os.open(directory,flags,dir_fd=fd)
            os.close(fd)
            fd=child
            if private and os.path.samestat(os.fstat(fd),private):
                raise ValueError('Internal storage is protected')
        parent=os.fstat(fd)
        if parent.st_uid!=os.getuid() or parent.st_mode & 0o022:
            raise ValueError('Use a user-owned folder without group or public write access')
        yield fd,p.name
    finally: os.close(fd)

def snapshot(path):
    with parent_fd(path) as (fd,leaf):
        st=os.stat(leaf,dir_fd=fd,follow_symlinks=False)
        parent=os.fstat(fd)
        return dict(path=path,identity=identity(st),change=st.st_ctime_ns,
                    folder=[parent.st_dev,parent.st_ino])

def bind(path):
    p=Path(path).expanduser()
    if p.is_symlink(): raise ValueError('Cannot register a symbolic link')
    return snapshot(str(p.parent.resolve(strict=True)/p.name))

def remove_exact(record):
    # Stage one directory entry privately and verify its identity again before unlinking.
    path=record['path']
    with parent_fd(path) as (parent,leaf):
        ps=os.fstat(parent)
        if [ps.st_dev,ps.st_ino]!=record['folder']: raise ValueError('Folder changed')
        flags=os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW
        held=os.open(leaf,flags,dir_fd=parent)
        try:
            st=os.fstat(held)
            if identity(st)!=record['identity'] or st.st_ctime_ns!=record['change']:
                raise ValueError('File changed. Review again.')
            tmp='.afteragent-'+uuid.uuid4().hex
            os.mkdir(tmp,0o700,dir_fd=parent)
            slot=os.open(tmp,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent)
            try:
                current=os.stat(leaf,dir_fd=parent,follow_symlinks=False)
                if identity(current)!=record['identity'] or current.st_ctime_ns!=record['change']:
                    raise ValueError('File changed before removal')
                os.rename(leaf,'target',src_dir_fd=parent,dst_dir_fd=slot)
                try:
                    staged=os.stat('target',dir_fd=slot,follow_symlinks=False)
                    if identity(staged)!=record['identity']:
                        raise ValueError('Target was replaced')
                    os.unlink('target',dir_fd=slot)
                except Exception as e:
                    raise RuntimeError('Deletion stopped. Inspect retained item at '+str(Path(path).parent/tmp/'target')) from e
            finally:
                os.close(slot)
                try: os.rmdir(tmp,dir_fd=parent)
                except OSError: pass
        finally: os.close(held)

def blocked(rows,name):
    r=rows[name]
    reasons=[]
    if state(r['leases'],time.time())!='REVIEW': reasons.append('Active or permanent retention')
    users=incoming(rows,name)
    if users: reasons.append('Still required by '+', '.join(users))
    f=r['file']
    if not f: reasons.append('Label only. No verified local file to delete.')
    else:
        try:
            if snapshot(f['path'])!=f: reasons.append('File contents, metadata or location changed. Check the file, then use refresh to accept it')
        except (OSError,ValueError) as e: reasons.append('Cannot verify file: '+str(e))
    return reasons

def info(rows,name):
    r=find(rows,name)
    print('Resource:',name,'|',state(r['leases'],time.time()))
    print('Recovery point:',r.get('backup','none'))
    print('Registered:',stamp(r['added']) if r['added'] else 'legacy record')
    print('Purpose:',ascii(r['note']) if r['note'] else 'unspecified')
    print('Tasks:',', '.join(k+' until '+(stamp(v) if v else 'permanent') for k,v in r['leases'].items()))
    print('Needs:',', '.join(r['needs']) or 'none recorded')
    print('Used by:',', '.join(incoming(rows,name)) or 'none recorded')
    if r['file']:
        f=r['file']
        print('Exact file:',ascii(f['path']))
        print('Registered size:',f['identity'][2],'bytes | inode:',f['identity'][1])
        print('Last modified at registration:',stamp(f['identity'][3]//10**9))
    for reason in blocked(rows,name): print('Deletion blocked:',reason)
    print('Only declared dependencies are known. Check other apps and users before deletion.')

def prompt_track(args):
    print('Resource:',args.resource,'| task:',args.task)
    if args.file: print('Local file:',ascii(args.file))
    if args.needs: print('Depends on:',', '.join(args.needs))
    if args.critical:
        print('Critical: saves a private, unencrypted recovery copy until explicitly purged.')
    if args.duration is None:
        mode=choice('Keep permanently, temporarily, or cancel? [p/t/c]',('p','permanent','permanently','t','temporary','temporarily','c','cancel'),'c')
        if mode.startswith('c'): return False
        if mode.startswith('t'): args.duration=ask_duration()
    return True

def change(args):
    name=args.resource
    if args.cmd=='track' and not prompt_track(args):
        note('track',name,'cancelled')
        return
    with locked():
        rows=registry()
        r=rows.get(name)
        if args.cmd=='track':
            if r is None: r=rows[name]=new_entry()
            if args.task in r['leases']: raise ValueError('Task already registered')
            if args.file:
                f=bind(args.file)
                if r['leases'] and r['file']!=f: raise ValueError('Cannot rebind existing resource')
                for k,v in rows.items():
                    other=v['file']
                    if k!=name and other and (other['path']==f['path'] or other['identity'][:2]==f['identity'][:2]):
                        raise ValueError('File already tracked as '+k)
                r['file']=f
            for dep in args.needs:
                if dep not in rows or dep==name: raise ValueError('Register the dependency first')
                if dep not in r['needs']: r['needs'].append(dep)
            if args.note:
                if not args.note.isprintable() or len(args.note)>300: raise ValueError('Use a short printable purpose')
                r['note']=args.note
            r['leases'][args.task]=int(time.time())+args.duration if args.duration else None
        elif r is None: raise ValueError('Unknown resource')
        elif args.cmd=='depends':
            if args.other not in rows or args.other==name: raise ValueError('Register a different dependency first')
            if args.other not in r['needs']: r['needs'].append(args.other)
        elif args.task not in r['leases']: raise ValueError('Unknown task')
        elif args.cmd=='extend':
            old=r['leases'][args.task]
            if old is None: raise ValueError('Permanent lease')
            r['leases'][args.task]=max(old,int(time.time()))+args.duration
        elif args.cmd=='keep': r['leases'][args.task]=None
        elif args.cmd=='untrack':
            if len(r['leases'])==1:
                if incoming(rows,name) or r['needs']: raise ValueError('Resolve declared relationships first')
                del rows[name]
            del r['leases'][args.task]
        audit_locked(args.cmd,name,'requested',task=getattr(args,'task',None),other=getattr(args,'other',None))
        touch(r)
        if args.cmd=='track' and args.critical:
            checkpoint_locked(name,r,rows)
        write(rows)
        audit_locked(args.cmd,name,'completed',leases=r['leases'],dependencies=r['needs'],recovery_id=r.get('backup'))
        print(state(r['leases'],time.time()) if r['leases'] else 'UNTRACKED',name)

def detach(name,other):
    before=readrows()
    if other not in find(before,name)['needs']: raise ValueError('No such dependency')
    print(name,'currently needs',other,'Neither resource will be deleted.')
    if question('Confirm this dependency has actually ended. Type YES to remove the link:')!='YES':
        note('detach',name,'declined',dependency=other)
        return
    with locked():
        rows=registry()
        if rows!=before: raise ValueError('Records changed. Start again.')
        audit_locked('detach',name,'approved',dependency=other)
        rows[name]['needs'].remove(other)
        touch(rows[name])
        write(rows)
        audit_locked('detach',name,'completed',dependency=other)

def review(name):
    try:
        return review_item(name)
    except (Exception,KeyboardInterrupt) as exc:
        note('review',name,'interrupted' if isinstance(exc,(EOFError,KeyboardInterrupt)) else 'failed',reason=type(exc).__name__)
        raise

def review_item(name):
    rows=readrows()
    r=find(rows,name)
    if state(r['leases'],time.time())!='REVIEW':
        note('review',name,'blocked',reason='retained')
        info(rows,name)
        return
    print('\nExpired:',name,'|',ascii(r['file']['path']) if r['file'] else 'tracking only')
    while True:
        reasons=blocked(rows,name)
        if reasons:
            note('review',name,'blocked',reason='dependency' if incoming(rows,name) else 'unverified target')
            print('Deletion unavailable.',' / '.join(reasons))
            prompt='More info, extend, keep permanently, or later? [i/e/k/l]'
        else:
            prompt='Delete this file? [yes/no/info/extend/keep]'
        answer=question(prompt).lower()
        if answer in ('','n','no','later','l'):
            note('review',name,'deferred')
            return
        if answer in ('i','info','more','details','more information'):
            note('review',name,'details')
            info(rows,name)
            continue
        if answer in ('e','extend','k','keep','permanent'):
            task=next(iter(r['leases']))
            if len(r['leases'])>1:
                print('Choose a task:',', '.join(r['leases']))
                task=question('Task ID?')
                if task not in r['leases']: continue
            seconds=ask_duration() if answer in ('e','extend') else None
            with locked():
                current=registry()
                if current.get(name)!=r: raise ValueError('Leases changed. Review again.')
                current[name]['leases'][task]=int(time.time())+seconds if seconds else None
                touch(current[name])
                action='extend' if seconds else 'keep'
                audit_locked(action,name,'approved',task=task)
                write(current)
                audit_locked(action,name,'completed',task=task,expires=current[name]['leases'][task])
            print('Retention updated for',name,task)
            return
        if answer not in ('y','yes') or reasons:
            print('Choose one of the available options.')
            continue
        if r['needs']:
            print('This file uses:',', '.join(r['needs']))
            if question('Leave those dependencies intact and delete only this file? [yes/no]').lower()!='yes':
                note('delete',name,'declined',reason='dependencies')
                return
        if len(r['leases'])>1:
            print('Expired shared claims:',', '.join(r['leases']))
            if question('Have all consumers released the file? [yes/no]').lower()!='yes':
                note('delete',name,'declined',reason='shared')
                return
        if r.get('backup'):
            print('Protected. Recovery copy will remain on disk. ID:',r['backup'])
        else:
            print('No recovery copy. Deletion is permanent. Decline and use protect first to enable recovery.')
        if question('Confirm no unlisted dependencies. Type DELETE '+name+' to proceed:')!='DELETE '+name:
            note('delete',name,'declined',reason='confirmation')
            return
        with locked():
            current=registry()
            if current!=rows or blocked(current,name):
                raise ValueError('State changed during consent. Nothing deleted. Review again.')
            verify_before_delete(name,r,current)
            audit_locked('delete',name,'approved',recovery_id=r.get('backup'),tasks=list(r['leases']),dependencies=r['needs'])
            remove_exact(r['file'])
            del current[name]
            try: write(current)
            except Exception as e:
                raise RuntimeError('File deleted but registry update failed. Reconcile metadata.') from e
            audit_locked('delete',name,'completed',recovery_id=r.get('backup'))
        print('Deleted only',name)
        if r.get('backup'): print('To recover:',CLI,'rerun',r['backup'])
        return

def reminders(watch):
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ValueError('Use review or watch in an interactive terminal')
    seen={}
    failed=[]
    if watch: print('Watching for expirations. Press Ctrl-C to quit. No action without consent.',flush=True)
    while True:
        rows=readrows()
        now=int(time.time())
        due=[k for k,v in rows.items() if state(v['leases'],now)=='REVIEW']
        for k in due:
            if seen.get(k)!=rows[k]['revision']:
                seen[k]=rows[k]['revision']
                # One bad item must not hide the others. Ctrl-C and end of input still stop.
                try: review(k)
                except Exception as exc:
                    failed.append(k)
                    print('Skipped',k+':',exc,flush=True)
        if not watch:
            if not due: print('No expired resources to review.')
            if failed: raise ValueError('Review failed for '+', '.join(failed))
            break
        remaining=[max(r['leases'].values())-now for r in rows.values() if state(r['leases'],now)=='ACTIVE']
        time.sleep(max(1,min([15]+remaining)))

def main():
    p=argparse.ArgumentParser(description='AfterAgent • local retention and individual file review')
    sub=p.add_subparsers(dest='cmd',required=True)
    for cmd in ('record','report','check','list','watch','scan','backups','repair-audit'): sub.add_parser(cmd)
    q=sub.add_parser('audit')
    q.add_argument('resource',type=label,nargs='?')
    q.add_argument('--json',action='store_true')
    for cmd in ('protect','refresh'):
        q=sub.add_parser(cmd)
        q.add_argument('resource',type=label)
    for cmd in ('rerun','restore','purge'):
        q=sub.add_parser(cmd)
        q.add_argument('token',type=label)
        if cmd!='purge': q.add_argument('--dry-run',action='store_true')
        else: q.add_argument('--old',action='store_true',help='Give a resource name instead of an ID. Purges all but its current copy')
    for cmd in ('track','extend','keep','untrack','depends','detach','info','review'):
        q=sub.add_parser(cmd)
        q.add_argument('resource',type=label,nargs='?' if cmd=='review' else None)
        if cmd in ('depends','detach'): q.add_argument('other',type=label)
        if cmd in ('track','extend','keep','untrack'): q.add_argument('task',type=label)
        if cmd=='track':
            q.add_argument('duration',type=duration,nargs='?')
            q.add_argument('--file',help='Explicitly bind one disposable local file')
            q.add_argument('--critical',action='store_true',help='Store a private plaintext recovery snapshot')
            q.add_argument('--note',default='')
            q.add_argument('--needs',action='append',default=[],help='Previously registered resource this one uses')
        elif cmd=='extend': q.add_argument('duration',type=duration)
    args=p.parse_args()
    os.umask(0o077)
    ROOT.mkdir(mode=0o700,exist_ok=True)
    if ROOT.is_symlink() or ROOT.stat().st_uid!=os.getuid() or ROOT.stat().st_mode & 0o077:
        raise ValueError('Requires a private user-owned directory')
    if args.cmd=='repair-audit': return repair_audit()
    if args.cmd in ('audit','scan','backups','protect','refresh','rerun','restore','purge'):
        if args.cmd=='audit': return show_history(args)
        if args.cmd=='scan': return scan()
        if args.cmd=='backups': return backups()
        try:
            if args.cmd=='protect': return protect(args.resource)
            if args.cmd=='refresh': return refresh(args.resource)
            if args.cmd=='purge': return purge_old(args.token) if args.old else purge(args.token)
            return rerun(args.token,args.dry_run)
        except (Exception,KeyboardInterrupt) as e:
            name=getattr(args,'resource',None)
            token=getattr(args,'token',None)
            if getattr(args,'old',False): name,token=token,None
            if token and re.fullmatch('[0-9a-f]{32}',token):
                with locked():
                    name=next((i['resource'] for i in reversed(audit_log()['entries']) if i['action']=='checkpoint' and i['details'].get('recovery_id')==token),'unknown')
            note('recovery' if args.cmd in ('rerun','restore') else args.cmd,name or 'unknown','failed',reason=type(e).__name__,recovery_id=token)
            raise
    if args.cmd=='record':
        raw=sys.stdin.buffer.read(2097153)
        if len(raw)>2097152: raise ValueError('Large payload')
        item=summarize(json.loads(raw),int(time.time()))
        with locked():
            save('events.json',load('events.json',[])[-99:]+[item])
            if item['event'] in ('SessionStart','Stop'):
                rows=registry()
                due=sum(state(r['leases'],time.time())=='REVIEW' for r in rows.values())
                if due: print(json.dumps({'systemMessage':f'AfterAgent: {due} expired. In your own terminal run: {CLI} review to inspect, extend, keep or approve an individual deletion.'}))
    elif args.cmd=='report':
        for row in reversed(load('events.json',[])[-100:]):
            print(stamp(row['ts']),row['session'][:12],row['event'],row['category'])
    elif args.cmd in ('list','check'):
        for key,r in sorted(readrows().items()):
            status=state(r['leases'],time.time())
            if args.cmd=='list' or status=='REVIEW':
                print(status,key,json.dumps({k:stamp(v) if v else 'permanent' for k,v in r['leases'].items()}))
    elif args.cmd=='info': info(readrows(),args.resource)
    elif args.cmd=='watch': reminders(True)
    elif args.cmd=='review':
        if args.resource: review(args.resource)
        else: reminders(False)
    else:
        try:
            if args.cmd=='detach': detach(args.resource,args.other)
            else: change(args)
        except (Exception,KeyboardInterrupt) as e:
            note(args.cmd,args.resource,'failed',reason=type(e).__name__)
            raise

if __name__=='__main__':
    try: main()
    except (KeyboardInterrupt,EOFError):
        print('Input interrupted. No further action.',file=sys.stderr)
        sys.exit(130)
    except Exception as exc:
        if sys.argv[1:]==['record']:
            print('AfterAgent hook unavailable. Check directory access and JSON format.',file=sys.stderr)
        else: print('AfterAgent:',exc,file=sys.stderr)
        sys.exit(1)
