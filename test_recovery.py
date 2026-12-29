"""Use disposable local fixtures only. No remote services."""
import base64
import io
import json
import os
from contextlib import redirect_stdout
from unittest.mock import patch
import test_review

app=test_review.app

class Recovery(test_review.unittest.TestCase):
    setUp=test_review.Consent.setUp
    neighbour_check=test_review.Consent.neighbour_check
    expire=test_review.Consent.expire
    cli=test_review.Consent.cli

    def track(self, *extras):
        self.cli('track','draft','A','1h','--file',self.a,'--critical',*extras)
        return app.registry()['draft']['backup']

    def log(self):
        return json.loads(self.cli('audit','--json'))

    def test_deleted_restore(self):
        self.a.write_bytes(bytes(range(256))*2)
        self.track()
        self.expire()
        self.cli('review','draft',replies='yes\nDELETE draft\n')
        self.assertFalse(self.a.exists())
        event=self.log()[-1]
        self.assertEqual((event['action'],event['outcome']),('delete','completed'))
        rid=event['details']['recovery_id']
        self.assertIn(rid,self.cli('backups'))
        self.cli('rerun',rid,'--dry-run')
        self.assertFalse(self.a.exists())
        self.cli('rerun',rid,replies='RESTORE draft\n')
        self.assertEqual(self.a.read_bytes(),bytes(range(256))*2)
        self.assertEqual(self.a.stat().st_mode&0o777,0o600)
        self.assertIn('KEEP',self.cli('list'))
        old=self.a.stat().st_ino
        self.assertIn('already present',self.cli('restore',rid))
        self.assertEqual(old,self.a.stat().st_ino)

    def test_external_removal_and_retry(self):
        rid=self.track()
        self.a.unlink()
        self.assertIn('MISSING',self.cli('scan'))
        with patch.object(app,'publish_copy',side_effect=OSError('unavailable')),self.assertRaises(OSError):
            self.cli('rerun',rid,replies='RESTORE draft\n')
        self.assertEqual(self.log()[-1]['outcome'],'failed')
        self.cli('rerun',rid,replies='RESTORE draft\n')
        self.assertEqual(self.a.read_text(),'alpha')
        self.assertEqual(self.log()[-1]['outcome'],'restored')

    def test_rejected(self):
        rid=self.track()
        self.a.unlink()
        self.cli('rerun',rid,replies='no\n')
        self.assertFalse(self.a.exists())
        with self.assertRaises(ValueError):
            self.cli('rerun',rid,replies='RESTORE draft\n',tty=False)
        self.assertFalse(self.a.exists())

    def test_occupied(self):
        rid=self.track()
        self.a.unlink()
        self.a.write_text('other work')
        with self.assertRaises(ValueError):
            self.cli('rerun',rid,replies='RESTORE draft\n')
        self.assertEqual(self.a.read_text(),'other work')

    def test_racing_file(self):
        rid=self.track()
        self.a.unlink()
        link=os.link
        def race(*args,**kw):
            self.a.write_text('new')
            return link(*args,**kw)
        with patch.object(app.os,'link',side_effect=race),self.assertRaises(FileExistsError):
            self.cli('rerun',rid,replies='RESTORE draft\n')
        self.assertEqual(self.a.read_text(),'new')

    def test_no_symlink(self):
        rid=self.track()
        self.a.unlink()
        self.a.symlink_to(self.b)
        with self.assertRaises(ValueError):
            self.cli('rerun',rid,replies='RESTORE draft\n')
        self.assertTrue(self.a.is_symlink())

    def test_backup_corruption_blocks_deletion(self):
        rid=self.track()
        self.expire()
        path=app.ROOT/app.copy_name(rid)
        backup=json.loads(path.read_text())
        backup['content']=base64.b64encode(b'fake!').decode()
        path.write_text(json.dumps(backup))
        self.assertIn('UNVERIFIED BACKUP',self.cli('scan'))
        with self.assertRaises(ValueError):
            self.cli('review','draft',replies='yes\nDELETE draft\n')
        self.assertTrue(self.a.exists())
        self.a.unlink()
        with self.assertRaises(ValueError):
            self.cli('rerun',rid,replies='RESTORE draft\n')
        self.assertFalse(self.a.exists())

    def test_path_rewrite(self):
        rid=self.track()
        self.a.unlink()
        path=app.ROOT/app.copy_name(rid)
        backup=json.loads(path.read_text())
        backup['meta']['entry']['file']['path']=str(self.home/'never')
        path.write_text(json.dumps(backup))
        with self.assertRaises(ValueError):
            self.cli('rerun',rid,replies='RESTORE draft\n')
        self.assertFalse((self.home/'never').exists())

    def test_audit_failure_blocks_delete(self):
        self.track()
        self.expire()
        path=app.ROOT/'audit.json'
        obj=json.loads(path.read_text())
        obj['entries'][0]['resource']='edited'
        path.write_text(json.dumps(obj))
        with self.assertRaises(ValueError): self.cli('audit')
        with self.assertRaises(ValueError): self.cli('review','draft',replies='yes\nDELETE draft\n')
        self.assertTrue(self.a.exists())

    def test_scope(self):
        self.cli('track','db','A','1d')
        rid=self.track('--needs','db')
        self.a.unlink()
        self.cli('rerun',rid,replies='RESTORE draft\n')
        self.assertEqual(app.registry()['draft']['needs'],['db'])
        self.assertEqual(app.incoming(app.registry(),'db'),['draft'])

    def test_missing_dependency(self):
        self.cli('track','db','A','1d')
        self.track('--needs','db')
        self.expire()
        self.cli('review','draft',replies='yes\nyes\nDELETE draft\n')
        rid=self.log()[-1]['details']['recovery_id']
        self.cli('untrack','db','A')
        with self.assertRaisesRegex(ValueError,'Missing dependency'):
            self.cli('rerun',rid,replies='RESTORE draft\n')
        self.assertFalse(self.a.exists())

    def test_privacy(self):
        self.track('--note','sensitive-purpose')
        data=self.cli('audit','draft','--json')
        self.assertNotIn('alpha',data)
        self.assertNotIn('sensitive-purpose',data)
        self.assertNotIn(str(self.home),data)
        self.assertTrue(all((p.stat().st_mode&0o077)==0 for p in app.ROOT.iterdir()))

    def test_opt_in_and_purge(self):
        self.cli('track','draft','A','1d','--file',self.a)
        self.assertEqual('',self.cli('backups'))
        self.cli('protect','draft',replies='PROTECT draft\n')
        rid=app.registry()['draft']['backup']
        with self.assertRaises(ValueError): self.cli('purge',rid,replies='PURGE '+rid+'\n')
        self.cli('untrack','draft','A')
        self.cli('purge',rid,replies='PURGE '+rid+'\n')
        self.assertEqual('',self.cli('backups'))
        self.assertEqual(self.a.read_text(),'alpha')

    def test_rename_parent(self):
        sub=self.home/'original'
        sub.mkdir()
        self.a=self.a.rename(sub/'a')
        rid=self.track()
        sub.rename(self.home/'moved')
        sub.mkdir()
        with self.assertRaises(ValueError): self.cli('rerun',rid,replies='RESTORE draft\n')
        self.assertFalse(self.a.exists())

    def test_no_oversized_or_unbound(self):
        with self.assertRaises(ValueError): self.cli('track','db','A','1h','--critical')
        with patch.object(app,'MAX_COPY',3),self.assertRaises(ValueError): self.track()
        self.assertTrue(self.a.exists())
        self.assertEqual({},app.registry())

    def test_no_audit_no_cleanup(self):
        self.track()
        self.expire()
        (app.ROOT/'audit.json').unlink()
        with self.assertRaises(ValueError):
            self.cli('review','draft',replies='yes\nDELETE draft\n')
        self.assertTrue(self.a.exists())

    def test_repair_interrupted_restore(self):
        rid=self.track()
        self.a.unlink()
        with patch.object(app,'write',side_effect=OSError('full')),self.assertRaises(OSError):
            self.cli('rerun',rid,replies='RESTORE draft\n')
        ino=self.a.stat().st_ino
        out=self.cli('rerun',rid,replies='RESTORE draft\n')
        self.assertIn('Repair tracking only',out)
        self.assertEqual(ino,self.a.stat().st_ino)
        self.assertIn('KEEP',self.cli('list'))

    def test_scan_includes_deleted(self):
        self.track()
        self.expire()
        self.cli('review','draft',replies='yes\nDELETE draft\n')
        self.assertIn('PREVIOUSLY DELETED',self.cli('scan'))
