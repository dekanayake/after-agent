"""Run the interactive CLI on real disposable fixtures in a private temporary HOME."""
import os
import sys
import io
import json
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch
from pathlib import Path
import importlib.util

spec=importlib.util.spec_from_file_location('afteragent',Path(__file__).parent/'plugins/afteragent/hooks/events.py')
app=importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)

class Screen(io.StringIO):
    def isatty(self): return True

class Consent(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home=Path(tmp.name)
        app.ROOT=self.home/'.afteragent'
        self.a=self.home/'fixture'
        self.b=self.home/'neighbour'
        self.a.write_text('alpha')
        self.b.write_text('beta')
        self.addCleanup(self.neighbour_check)

    def neighbour_check(self):
        self.assertEqual(self.b.read_text(),'beta')

    def cli(self,*args,replies='',tty=True):
        inp=(Screen if tty else io.StringIO)(replies)
        out=Screen()
        with patch.object(sys,'argv',['afteragent.py',*map(str,args)]),patch.object(sys,'stdin',inp),redirect_stdout(out):
            app.main()
        return out.getvalue()

    def expire(self,name='draft',task='A'):
        data=app.registry()
        data[name]['leases'][task]=int(time.time())-5
        app.write(data)

    def seed(self):
        self.cli('track','draft','A','5m','--file',self.a)
        self.expire()

    def test_temporary_prompt(self):
        output=self.cli('track','draft','A','--file',self.a,replies='temporary\nbad\n3d\n')
        self.assertIn('How long?',output)
        self.assertAlmostEqual(app.registry()['draft']['leases']['A']-time.time(),259200,delta=3)

    def test_permanent(self):
        self.cli('track','draft','A','--file',self.a,replies='permanently\n')
        self.assertIn('blocked',self.cli('review','draft',replies='yes\nDELETE draft\n'))
        self.assertTrue(self.a.exists())

    def test_info_and_confirm(self):
        self.seed()
        output=self.cli('review','draft',replies='info\nyes\nDELETE draft\n')
        self.assertIn('Registered size',output)
        self.assertFalse(self.a.exists())
        self.assertNotIn('draft',app.registry())

    def test_refusals(self):
        self.seed()
        for answer in ('no\n','\n','yes\nDELETE different\n','yes\n\n'):
            self.cli('review','draft',replies=answer)
            self.assertTrue(self.a.exists())
        with self.assertRaises(EOFError): self.cli('review','draft',replies='yes\n')
        with self.assertRaises(ValueError): self.cli('review','draft',replies='yes\nDELETE draft\n',tty=False)
        self.assertTrue(self.a.exists())

    def test_active_shared(self):
        self.seed()
        self.cli('track','draft','B','2d')
        self.cli('review','draft',replies='yes\nDELETE draft\n')
        self.assertTrue(self.a.exists())
        self.expire(task='B')
        self.cli('review','draft',replies='yes\nno\n')
        self.assertTrue(self.a.exists())

    def test_dependency_incoming(self):
        self.seed()
        self.cli('track','client','B','1h','--needs','draft')
        self.assertIn('required by client',self.cli('review','draft',replies='yes\nlater\n'))
        self.assertTrue(self.a.exists())
        self.cli('detach','client','draft',replies='no\n')
        self.assertEqual(app.incoming(app.registry(),'draft'),['client'])
        self.cli('detach','client','draft',replies='YES\n')
        self.assertFalse(app.incoming(app.registry(),'draft'))

    def test_outgoing_no_cascade(self):
        self.cli('track','source','B','1d','--file',self.b)
        self.seed()
        self.cli('depends','draft','source')
        self.cli('review','draft',replies='yes\nno\n')
        self.assertTrue(self.a.exists())
        self.cli('review','draft',replies='yes\nyes\nDELETE draft\n')
        self.assertFalse(self.a.exists())
        self.assertIn('source',app.registry())

    def test_renew_at_prompt(self):
        self.seed()
        def answer(prompt):
            if 'Type DELETE' in prompt:
                self.cli('extend','draft','A','1d')
                return 'DELETE draft'
            return 'yes'
        with patch.object(app,'question',answer),self.assertRaises(ValueError):
            self.cli('review','draft')
        self.assertTrue(self.a.exists())

    def test_file_swap_at_prompt(self):
        self.seed()
        def answer(prompt):
            if 'Type DELETE' in prompt:
                self.a.rename(self.home/'original')
                self.a.write_text('replacement')
                return 'DELETE draft'
            return 'yes'
        with patch.object(app,'question',answer),self.assertRaises(ValueError): self.cli('review','draft')
        self.assertEqual(self.a.read_text(),'replacement')
        self.assertEqual((self.home/'original').read_text(),'alpha')

    def test_reject_links_directories(self):
        shortcut=self.home/'shortcut'
        shortcut.symlink_to(self.b)
        for path in (shortcut,self.home,app.ROOT/'events.json'):
            with self.assertRaises((OSError,ValueError)): self.cli('track','bad','A','1d','--file',path)
        os.link(self.b,self.home/'alias')
        with self.assertRaises(ValueError): self.cli('track','bad','A','1d','--file',self.b)

    def test_label_no_delete(self):
        self.cli('track','prod-db','A','5m')
        self.expire('prod-db')
        self.assertIn('Label only',self.cli('review','prod-db',replies='yes\nlater\n'))
        self.assertIn('prod-db',app.registry())

    def test_extend_and_keep(self):
        self.seed()
        self.cli('review','draft',replies='extend\n1h\n')
        self.assertFalse(self.cli('check'))
        self.expire()
        self.cli('review','draft',replies='keep\n')
        self.assertIn('KEEP',self.cli('list'))

    def test_changed_file(self):
        self.seed()
        self.a.write_text('more')
        self.assertIn('changed',self.cli('review','draft',replies='yes\nno\n'))
        self.assertEqual(self.a.read_text(),'more')

    def test_upgrade(self):
        self.cli('list')
        app.save('resources.json',{'old':{'X':None,'A':1}})
        self.cli('track','new','Y','1d')
        self.assertEqual(app.registry()['old']['leases'],{'X':None,'A':1})
        self.assertIsNone(app.registry()['old']['file'])

    def test_watch(self):
        self.seed()
        with patch.object(app.time,'sleep',side_effect=KeyboardInterrupt),self.assertRaises(KeyboardInterrupt):
            self.cli('watch',replies='keep\n')
        self.assertIn('KEEP',self.cli('list'))

    def test_storage_protected_any_case(self):
        self.cli('list')
        inner=app.ROOT/'inner.json'
        inner.write_text('{}')
        alias=self.home/'.AFTERAGENT'/'inner.json'
        for path in (inner,alias):
            with self.assertRaises((OSError,ValueError)): self.cli('track','bad','A','1d','--file',path)
        self.assertEqual({},app.registry())

    def test_unknown_resource_message(self):
        for args in (('info','x'),('review','x'),('protect','x'),('detach','x','y')):
            with self.assertRaisesRegex(ValueError,'Unknown resource: x'): self.cli(*args)

    def test_failed_item_does_not_stop_others(self):
        self.seed()
        self.cli('track','later','A','1h')
        self.expire('later')
        for command,error in (('review',ValueError),('watch',KeyboardInterrupt)):
            visited=[]
            def item(name):
                visited.append(name)
                if name=='draft': raise ValueError('File changed')
            with patch.object(app,'review_item',item),patch.object(app.time,'sleep',side_effect=KeyboardInterrupt):
                with self.assertRaises(error): self.cli(command)
            self.assertEqual(visited,['draft','later'])
        self.assertTrue(self.a.exists())

if __name__=='__main__': unittest.main()
