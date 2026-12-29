"""Offline checks in an isolated temporary home."""
import json, os, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
root=Path(__file__).resolve().parent
plugin=root/'plugins'/'afteragent'
hooks=json.loads((plugin/'hooks/hooks.json').read_text())['hooks']
with tempfile.TemporaryDirectory() as home:
    env=dict(os.environ,HOME=home,CLAUDE_PLUGIN_ROOT=str(plugin))
    storage=Path(home)/'.afteragent'
    def hook(kind):
        event=dict(session_id='private-session',hook_event_name=kind,tool_name='Bash',
                   tool_input={'command':'private-argument'},tool_response='private-result')
        cmd=hooks[kind][0]['hooks'][0]['command']
        return subprocess.run(['/bin/sh','-c',cmd],input=json.dumps(event),text=True,env=env,
                              capture_output=True,check=True).stdout
    def cli(*args,success=True):
        r=subprocess.run([sys.executable,'-I',str(root/'afteragent.py'),*args],env=env,
                         text=True,capture_output=True)
        assert (r.returncode==0)==success, r
        return r.stdout
    for kind in ['SessionStart','PostToolUse','Stop','SessionEnd']: hook(kind)
    ep=storage/'events.json'
    rp=storage/'resources.json'
    rows=json.loads(ep.read_text())
    assert len(rows)==4 and rows[1]['category']=='shell' and 'private' not in ep.read_text()
    assert 'SessionEnd' in cli('report')
    with ThreadPoolExecutor(8) as ex:
        list(ex.map(hook,['PostToolUse']*16))
        list(ex.map(lambda i:cli('track','test',f'task-{i}','2d'),range(12)))
    assert len(json.loads(ep.read_text()))==20 and len(json.loads(rp.read_text())['items']['test']['leases'])==12
    cli('track','shared','A','1h')
    cli('track','shared','B','1d')
    data=json.loads(rp.read_text())
    data['items']['shared']['leases']['A']=int(time.time())-10
    rp.write_text(json.dumps(data))
    assert 'ACTIVE shared' in cli('list') and not cli('check')
    cli('untrack','shared','B')
    assert 'REVIEW shared' in cli('check') and 'systemMessage' in hook('SessionStart')
    assert 'ACTIVE' in cli('extend','shared','A','2d') and not cli('check')
    assert 'KEEP' in cli('keep','shared','A')
    cli('track','shared','A','1d',success=False)
    assert ep.stat().st_mode & 0o077==rp.stat().st_mode & 0o077==0
    rp.write_text('{invalid')
    cli('track','sample','C','2d',success=False)
    assert rp.read_text()=='{invalid'
    assert {x.name for x in storage.iterdir()}=={'.lock','events.json','resources.json','audit.json'}
    print('PASS: hooks, privacy, concurrency, shared leases, expiry, renewal, retention, malformed input.')
