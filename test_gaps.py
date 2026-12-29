"""Changed files, damaged records and leftover copies. Disposable fixtures only."""
import json
import os
import shlex
import subprocess
import sys
import test_review

app=test_review.app

class Gaps(test_review.unittest.TestCase):
    setUp=test_review.Consent.setUp
    neighbour_check=test_review.Consent.neighbour_check
    expire=test_review.Consent.expire
    cli=test_review.Consent.cli

    def track(self,*extras):
        self.cli('track','draft','A','1h','--file',self.a,*extras)
        return app.registry()['draft'].get('backup')

    def copies(self):
        return {p.stem[9:] for p in app.ROOT.glob('recovery-*.json')}

    def test_refresh_then_delete(self):
        self.track()
        self.a.write_text('edited')
        self.expire()
        self.assertIn('refresh',self.cli('review','draft',replies='later\n'))
        self.cli('refresh','draft',replies='no\n')
        self.assertIn('CHANGED',self.cli('scan'))
        self.cli('refresh','draft',replies='REFRESH draft\n')
        self.cli('review','draft',replies='yes\nDELETE draft\n')
        self.assertFalse(self.a.exists())

    def test_refresh_replaced_and_protected(self):
        first=self.track('--critical')
        other=self.home/'new'
        other.write_text('replacement')
        other.replace(self.a)
        self.assertIn('different file',self.cli('refresh','draft',replies='REFRESH draft\n'))
        rid=app.registry()['draft']['backup']
        self.assertNotEqual(first,rid)
        self.a.unlink()
        self.cli('rerun',rid,replies='RESTORE draft\n')
        self.assertEqual(self.a.read_text(),'replacement')

    def test_refresh_refusals(self):
        self.track()
        self.assertIn('No change',self.cli('refresh','draft'))
        self.a.write_text('edited')
        def swap(prompt):
            self.a.write_text('edited again')
            return 'REFRESH draft'
        with test_review.patch.object(app,'question',swap),self.assertRaises(ValueError): self.cli('refresh','draft')
        self.a.unlink()
        with self.assertRaisesRegex(ValueError,'missing'): self.cli('refresh','draft')
        self.a.symlink_to(self.b)
        with self.assertRaises(ValueError): self.cli('refresh','draft',replies='REFRESH draft\n')

    def test_purge_damaged_copy(self):
        rid=self.track('--critical')
        path=app.ROOT/app.copy_name(rid)
        path.write_text('{bad')
        with self.assertRaisesRegex(ValueError,'still protecting'): self.cli('purge',rid,replies='PURGE '+rid+'\n')
        self.cli('untrack','draft','A')
        self.cli('purge',rid,replies='no\n')
        self.assertTrue(path.exists())
        self.cli('purge',rid,replies='PURGE '+rid+'\n')
        self.assertFalse(path.exists())
        self.assertEqual(self.a.read_text(),'alpha')

    def test_purge_old(self):
        self.track('--critical')
        for _ in range(2): self.cli('protect','draft',replies='PROTECT draft\n')
        active=app.registry()['draft']['backup']
        self.cli('purge','draft','--old',replies='no\n')
        self.assertEqual(len(self.copies()),3)
        self.cli('purge','draft','--old',replies='PURGE OLD draft\n')
        self.assertEqual(self.copies(),{active})

    def test_purge_old_untracked_keeps_newest(self):
        self.track('--critical')
        self.cli('protect','draft',replies='PROTECT draft\n')
        newest=app.registry()['draft']['backup']
        self.cli('untrack','draft','A')
        self.cli('purge','draft','--old',replies='PURGE OLD draft\n')
        self.assertEqual(self.copies(),{newest})

    def test_purge_old_refuses_when_current_is_damaged(self):
        self.track('--critical')
        self.cli('protect','draft',replies='PROTECT draft\n')
        (app.ROOT/app.copy_name(app.registry()['draft']['backup'])).write_text('{bad')
        with self.assertRaisesRegex(ValueError,'Nothing purged'): self.cli('purge','draft','--old',replies='PURGE OLD draft\n')
        self.assertEqual(len(self.copies()),2)

    def test_repair_history(self):
        rid=self.track('--critical')
        log=app.ROOT/'audit.json'
        with self.assertRaisesRegex(ValueError,'intact'): self.cli('repair-audit')
        for damage in ('{bad','{}','{"entries":[1],"head":"x"}'):
            log.write_text(damage)
            with self.assertRaisesRegex(ValueError,'repair-audit'): self.cli('extend','draft','A','1h')
            self.cli('repair-audit',replies='no\n')
            self.assertEqual(log.read_text(),damage)
            self.assertIn('NOT CONFIRMED',self.cli('repair-audit',replies='REPAIR HISTORY\n'))
            self.assertIn(damage,[p.read_text() for p in app.ROOT.glob('audit-damaged-*')])
        self.cli('extend','draft','A','1h')
        self.a.unlink()
        self.cli('rerun',rid,replies='RESTORE draft\n')
        self.assertEqual(self.a.read_text(),'alpha')

    def test_repair_refuses_rewritten_copy(self):
        rid=self.track('--critical')
        path=app.ROOT/app.copy_name(rid)
        doc=json.loads(path.read_text())
        doc['meta']['entry']['file']['path']=str(self.home/'elsewhere')
        path.write_text(json.dumps(doc))
        log=json.loads((app.ROOT/'audit.json').read_text())
        log['head']='wrong'
        (app.ROOT/'audit.json').write_text(json.dumps(log))
        self.assertIn('Leave unverified',self.cli('repair-audit',replies='REPAIR HISTORY\n'))
        with self.assertRaises(ValueError): self.cli('rerun',rid,replies='RESTORE draft\n')

    def test_repair_missing_history(self):
        rid=self.track('--critical')
        (app.ROOT/'audit.json').unlink()
        self.cli('repair-audit',replies='REPAIR HISTORY\n')
        self.assertIn(rid,self.cli('backups'))

    def test_scan_lists_untracked_missing(self):
        rid=self.track('--critical')
        self.cli('untrack','draft','A')
        self.assertNotIn(rid,self.cli('scan'))
        self.a.unlink()
        out=self.cli('scan')
        self.assertIn('NOT TRACKED, FILE MISSING',out)
        self.assertIn(rid,out)

    def test_reminder_command_works(self):
        self.track()
        self.expire()
        env=dict(os.environ,HOME=str(self.home))
        event=json.dumps(dict(session_id='s',hook_event_name='Stop'))
        out=subprocess.run([sys.executable,'-I',app.__file__,'record'],input=event,text=True,env=env,capture_output=True,check=True).stdout
        command=json.loads(out)['systemMessage'].split('run: ')[1].split(' review')[0]
        listed=subprocess.run([sys.executable,*shlex.split(command)[1:],'list'],cwd='/',env=env,text=True,capture_output=True,check=True).stdout
        self.assertIn('REVIEW draft',listed)

if __name__=='__main__': test_review.unittest.main()
