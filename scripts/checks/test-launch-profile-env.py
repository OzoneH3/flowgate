#!/usr/bin/env python3
"""Execute the launcher with injected configuration/exec; never start a daemon."""
import json
import os
import pathlib
import runpy
import subprocess
import time
import tempfile
import types
import unittest
from unittest.mock import patch
ROOT=pathlib.Path(__file__).resolve().parents[2]
class Stopped(Exception):pass
class LaunchEnvironment(unittest.TestCase):
 def launch(self,extra):
  read=pathlib.Path.read_text;exists=pathlib.Path.exists
  def config(p,*args,**kw):
   if str(p)=='/etc/flowgate/zones.json':return json.dumps({'local':[],'internet':[]})
   return read(p,*args,**kw)
  def present(p):
   if str(p) in ['/etc/flowgate/administrator.json','/etc/flowgate/wine.json']:return False
   return exists(p)
  tuner=json.dumps([{'id':1,'attach_type':'cgroup_sock_ops','name':'bpftune_conn_fixture'}]).encode()
  with patch.dict(os.environ,{'PATH':'untrusted','LD_PRELOAD':'untrusted','PYTHONPATH':'untrusted','NOTIFY_SOCKET':'@fixture',**extra},clear=True), patch.object(pathlib.Path,'read_text',autospec=True,side_effect=config), patch.object(pathlib.Path,'exists',autospec=True,side_effect=present), patch.object(subprocess,'check_output',return_value=tuner), patch.object(time,'sleep'), patch.object(os,'execve',side_effect=Stopped) as execute:
   with self.assertRaises(Stopped):runpy.run_path(str(ROOT/'deployment/launch'),run_name='__main__')
  return execute.call_args.args
 def test_default_scrubs_environment(self):
  _,args,env=self.launch({})
  self.assertEqual(env,{'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8','NOTIFY_SOCKET':'@fixture'})
  self.assertEqual(args[1],'serve');self.assertIn('--restore-udp',args);self.assertIn('--allow-protection',args)
  self.assertIn('--require-protection-state',args)
 def test_only_explicit_profile_directory_is_forwarded(self):
  _,args,env=self.launch({'FLOWGATE_PROFILE_DIR':'/private/profile;literal'})
  self.assertEqual(env['FLOWGATE_PROFILE_DIR'],'/private/profile;literal')
  self.assertEqual(set(env),{'PATH','LANG','NOTIFY_SOCKET','FLOWGATE_PROFILE_DIR'})
  self.assertNotIn('/private/profile;literal',args)
 def test_manual_capture_opt_in_survives_launcher(self):
  _,_,env=self.launch({'FLOWGATE_PROFILE_DIR':'/private/profile','FLOWGATE_PROFILE_MANUAL':'1'})
  self.assertEqual(env['FLOWGATE_PROFILE_MANUAL'],'1')
  self.assertEqual(set(env),{'PATH','LANG','NOTIFY_SOCKET','FLOWGATE_PROFILE_DIR','FLOWGATE_PROFILE_MANUAL'})
 def test_unknown_manual_values_are_not_forwarded(self):
  for value in ("", "0", "true", "unknown"):
   self.assertNotIn("FLOWGATE_PROFILE_MANUAL",self.launch({"FLOWGATE_PROFILE_DIR":"/private/profile","FLOWGATE_PROFILE_MANUAL":value})[2])
 def test_manual_flag_without_directory_does_not_arm(self):
  self.assertNotIn('FLOWGATE_PROFILE_MANUAL',self.launch({'FLOWGATE_PROFILE_MANUAL':'1'})[2])
 def test_empty_opt_in_is_omitted(self):
  self.assertNotIn('FLOWGATE_PROFILE_DIR',self.launch({'FLOWGATE_PROFILE_DIR':''})[2])
 def packaged(self,folder,uid=0):
  original=os.open
  stat=os.fstat
  def load(path,*args,**kwargs):
   return original(folder if path=='/etc/flowgate' else path,*args,**kwargs)
  def info(fd):
   st=stat(fd)
   return types.SimpleNamespace(st_mode=st.st_mode,st_uid=uid,st_size=st.st_size,st_nlink=st.st_nlink)
  with patch.object(pathlib.Path,'is_file',autospec=True,side_effect=lambda p:p.name=='standalone-release.json'),patch.object(os,'open',side_effect=load),patch.object(os,'fstat',side_effect=info):
   return self.launch({'FLOWGATE_UDP_RECEIVER_INTERFACES':'untrusted','FLOWGATE_TEMPORARY_UDP':'1'})[1]
 def test_no_enrollment_by_default_or_environment(self):
  with tempfile.TemporaryDirectory() as folder:
   args=self.packaged(folder)
   self.assertNotIn('--udp-receiver-interfaces',args)
   self.assertNotIn('--temporary-udp',args)
 def test_ethernet_enrollment_is_separate_from_permissions(self):
  with tempfile.TemporaryDirectory() as folder:
   cfg=pathlib.Path(folder)/'udp-receiver.json'
   for names,temporary in [(['enp1s0'],False),(['enp1s0'],True),(['enp1s0','enp2s0'],True)]:
    cfg.write_text(json.dumps({'schema':1,'interfaces':names,'temporary':temporary}))
    args=self.packaged(folder)
    self.assertEqual(args[args.index('--udp-receiver-interfaces')+1],','.join(names))
    self.assertEqual('--temporary-udp' in args,temporary)
 def test_invalid_or_untrusted_udp_enrollment(self):
  with tempfile.TemporaryDirectory() as folder:
   cfg=pathlib.Path(folder)/'udp-receiver.json'
   valid={'schema':1,'interfaces':['enp1s0'],'temporary':True}
   for change in [{'schema':True},{'schema':2},{'automatic':True},{'temporary':1},{'temporary':None},{'interfaces':[]},{'interfaces':'eth0'},{'interfaces':['a','a']},{'interfaces':['bad,scope']},{'interfaces':['a','b','c']}]:
    cfg.write_text(json.dumps({**valid,**change}))
    with self.assertRaises(SystemExit): self.packaged(folder)
   for invalid in [json.dumps(valid)[:-1]+',"temporary":true}',json.dumps(valid)+' '*4097,'{}','{']:
    cfg.write_text(invalid)
    with self.assertRaises(SystemExit):self.packaged(folder)
   cfg.write_text(json.dumps(valid))
   with self.assertRaises(SystemExit):self.packaged(folder,1000)
   cfg.chmod(0o666)
   with self.assertRaises(SystemExit):self.packaged(folder)
   cfg.unlink()
   cfg.symlink_to('absent')
   with self.assertRaises(OSError): self.packaged(folder)
if __name__=='__main__':unittest.main()
