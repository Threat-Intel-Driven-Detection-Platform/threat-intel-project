import importlib.util
from pathlib import Path
import unittest
s=importlib.util.spec_from_file_location('runner',Path(__file__).resolve().parents[1]/'code'/'run_final_integration.py')
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
class Tests(unittest.TestCase):
 def test_joins_and_separates_denominators(self):
  det=[{'match_id':'1','ioc_id':'A','ioc':'a','risk_score':18},{'match_id':'2','ioc_id':'A','ioc':'a'}]
  alerts=[{'data':{'match_id':'1'}}]
  result={'groups':[{'mapping_status':'candidate_only','technique_id':'T1595','match_ids':['1']}], 'candidate_techniques':['T1595'],'candidate_groups_total':1,'unique_alerts_associated':1}
  summary,links=m.cross_reference(det,alerts,result)
  self.assertEqual(summary['detections_without_wazuh_alert'],1)
  self.assertEqual(summary['distinct_original_ioc_records_in_detections'],1)
  self.assertEqual(links[0]['candidate_techniques'],['T1595'])
  self.assertEqual(links[0]['confirmed_techniques'],[])
 def test_bad_reference_rejected(self):
  with self.assertRaises(ValueError):m.cross_reference([{'match_id':'1'}],[{'data':{'match_id':'1'}}],{'groups':[{'mapping_status':'candidate_only','technique_id':'T1595','match_ids':['absent']}],'candidate_techniques':[]})
 def test_duplicate_alert_rejected(self):
  with self.assertRaises(ValueError):m.cross_reference([{'match_id':'1'}],[{'data':{'match_id':'1'}},{'data':{'match_id':'1'}}],{'groups':[],'candidate_techniques':[]})
if __name__=='__main__':unittest.main(verbosity=2)
