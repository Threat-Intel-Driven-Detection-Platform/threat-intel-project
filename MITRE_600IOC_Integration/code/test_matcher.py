"""Test dynamic candidate screening on isolated known inputs."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from argparse import Namespace

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('mapper',HERE/'mitre_multi_matcher.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

def args():
 return Namespace(internal_cidr=['10.0.0.0/8','192.168.0.0/16'],window_seconds=600,min_events=5,min_ports=5,min_targets=5,min_beacons=6,max_interval_cv=0.3,alerts=Path('fixture.jsonl'),dataset='TEST')

def row(i,src='198.51.100.2',dst='203.0.113.6',port=80,log='conn.log',timestamp=1790000000,**kw):
 d={'match_id':f'M-{i}','src_ip':src,'dst_ip':dst,'dst_port':port,'evidence_source':log,'timestamp':timestamp};d.update(kw)
 return m.ev_of({'data':d},i)

class BehaviorTests(unittest.TestCase):
 def test_external_multi_port(self):
  ev=[row(i,port=1000+i) for i in range(8)]
  r=m.analyze(ev,args());self.assertEqual(r['candidate_techniques'],['T1595'])
  self.assertEqual(r['groups'][0]['mapping_status'],'candidate_only')
 def test_internal_service_discovery_not_external_scan(self):
  ev=[row(i,src='10.1.1.2',dst='10.1.1.5',port=200+i) for i in range(8)]
  self.assertEqual(m.analyze(ev,args())['candidate_techniques'],['T1046'])
 def test_block_scan(self):
  ev=[row(i,dst=f'203.0.113.{i+10}',port=443) for i in range(9)]
  self.assertEqual(m.analyze(ev,args())['candidate_techniques'],['T1595.001'])
 def test_ioc_only_no_mapping(self):
  ev=[row(i,port=443,threat_type='botnet_cc') for i in range(9)]
  self.assertEqual(m.analyze(ev,args())['candidate_techniques'],[])
 def test_dns_beacon_requires_c2_context(self):
  ev=[row(i,log='dns.log',query='abc.example',timestamp=1790000000+20*i,threat_type='botnet_cc') for i in range(8)]
  self.assertEqual(m.analyze(ev,args())['candidate_techniques'],['T1071.004'])
  for e in ev:e['threat']='phishing'
  self.assertEqual(m.analyze(ev,args())['candidate_techniques'],[])
 def test_web_beacon(self):
  ev=[row(i,log='http.log',host='abc.example',timestamp=1790000000+20*i,threat_type='botnet_cc') for i in range(8)]
  self.assertEqual(m.analyze(ev,args())['candidate_techniques'],['T1071.001'])
 def test_transfer_needs_file_evidence(self):
  a=row(1,log='http.log',uri='/dl/payload.exe',method='GET',status_code=200,resp_bytes=1234,fuid='FILE1')
  self.assertEqual(m.analyze([a],args())['candidate_techniques'],['T1105'])
  a['fuid']=None
  self.assertEqual(m.analyze([a],args())['candidate_techniques'],[])
 def test_no_timestamp_no_scans(self):
  ev=[row(i,port=1000+i,timestamp=None) for i in range(8)]
  self.assertEqual(m.analyze(ev,args())['candidate_techniques'],[])
 def test_window_split(self):
  ev=[row(i,port=1000+i,timestamp=1790000000+i*600) for i in range(8)]
  self.assertEqual(m.analyze(ev,args())['candidate_techniques'],[])
 def test_not_confirmed(self):
  ev=[row(i,port=1000+i) for i in range(8)]
  result=m.analyze(ev,args());self.assertEqual(result['confirmed_techniques'],0)

if __name__=='__main__':unittest.main(verbosity=2)
