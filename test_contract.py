"""Eight focused local tests with controlled model/runtime outputs; no network."""
import copy
import importlib.util
import json
from pathlib import Path
import sys
import types
import unittest

class UserError(Exception): pass
class Return:
    def __init__(self, calldata): self.calldata = calldata

def load():
    runtime = types.SimpleNamespace(output=None, second=None, mutate=None, phase=0, prompts=[])
    gl = types.ModuleType('genlayer')
    gl.contract = types.SimpleNamespace(Contract=object)
    gl.storage = types.SimpleNamespace(TreeMap=dict)
    gl.public = types.SimpleNamespace(write=lambda x:x, view=lambda x:x)
    gl.message = types.SimpleNamespace(sender_address='0x'+'1'*40)
    def prompt(p, response_format):
        runtime.prompts.append(p)
        output = runtime.second if runtime.phase and runtime.second is not None else runtime.output
        if isinstance(output, Exception): raise output
        return copy.deepcopy(output)
    def run(leader, validator):
        runtime.phase=0; value=leader()
        if runtime.mutate: value=runtime.mutate(copy.deepcopy(value))
        runtime.phase=1
        if not validator(Return(value)): raise AssertionError('Receipt disagreement')
        return value
    gl.nondet=types.SimpleNamespace(exec_prompt=prompt)
    gl.vm=types.SimpleNamespace(UserError=UserError, Return=Return, run_nondet_default=run)
    ty=types.ModuleType('genlayer.types'); ty.u64=int; ty.__all__=['u64']
    old={k:sys.modules.get(k) for k in ['genlayer','genlayer.types']}
    sys.modules.update({'genlayer':gl,'genlayer.types':ty})
    try:
        spec=importlib.util.spec_from_file_location('TruthStencil',Path(__file__).with_name('TruthStencil.py'))
        m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    finally:
        for k,v in old.items():
            if v is None: sys.modules.pop(k,None)
            else: sys.modules[k]=v
    c=m.TruthStencil();c.policies={};c.attempts={}
    return m,c,runtime,gl

class TruthStencilTests(unittest.TestCase):
    def setUp(self):
        self.m,self.c,self.r,self.gl=load()
        self.flags=[{'name':'tests','meaning':'All required technical tests passed','direction':'POSITIVE'},
                    {'name':'blocker','meaning':'An unresolved release blocker exists','direction':'NEGATIVE'}]
        self.r.output={'labels':['DENY','ALLOW','DENY','DENY'],'closed_world':'COMPLETE'}
    def open(self,flags=None):
        return self.c.open_policy('Synthetic release gate','Allow only when tests are true and blocker is false.',json.dumps(flags or self.flags))
    def assess(self,id=0):return self.c.assess(id,self.c.get_policy(id)['policy_hash'])

    def test_certification_activation_and_deterministic_lookup(self):
        self.open(); result=self.assess();self.assertEqual(result['decision'],'CERTIFIED')
        self.assertEqual(result['analysis']['minimal_allow'],[3])
        item=self.c.get_policy(0); cert=self.c.activate(0,item['receipt_hash'])
        for mask in range(4):self.assertEqual(self.c.decide(0,cert,mask)['allowed'],mask==1)
        self.assertEqual(len(self.r.prompts),2)

    def test_antichain_matches_independent_subset_reference(self):
        flags=[{'name':x,'meaning':'Technical flag '+x,'direction':'POSITIVE'} for x in ['A','B','C']]
        labels=['ALLOW' if (mask&3)==3 or mask&4 else 'DENY' for mask in range(8)]
        actual=self.m.analyze(labels,flags)
        reference=[mask for mask in range(8) if labels[mask]=='ALLOW' and not any(
            other!=mask and (other&mask)==other and labels[other]=='ALLOW' for other in range(8))]
        self.assertEqual(actual['minimal_allow'],reference);self.assertEqual(reference,[3,4])

    def test_non_monotone_policy_records_counterexample(self):
        self.open([self.flags[0]]);self.r.output={'labels':['ALLOW','DENY'],'closed_world':'COMPLETE'}
        result=self.assess();self.assertEqual(result['decision'],'NON_MONOTONE')
        self.assertEqual(result['analysis']['witness'],{'from':0,'to':1,'flag_index':0})
        with self.assertRaises(UserError):self.c.activate(0,self.c.get_policy(0)['receipt_hash'])

    def test_uncertain_and_malformed_results_never_activate(self):
        self.open();self.r.output={'labels':['UNCERTAIN']*4,'closed_world':'UNCERTAIN'}
        self.assertEqual(self.assess()['decision'],'UNRESOLVED')
        self.r.output={'wrong':'schema'};self.assess()
        item=self.c.get_policy(0);self.assertEqual(item['status'],'UNRESOLVED_FINAL')
        self.assertIsNone(self.c.get_attempt(0,1)['table'])
        with self.assertRaises(UserError):self.assess()
        with self.assertRaises(UserError):self.c.activate(0,item['receipt_hash'])

    def test_owner_and_hash_guards(self):
        self.open();self.gl.message.sender_address='0x'+'2'*40
        with self.assertRaises(UserError):self.assess()
        with self.assertRaises(UserError):self.c.cancel(0)
        self.gl.message.sender_address='0x'+'1'*40
        with self.assertRaises(UserError):self.c.assess(0,'0'*64)
        self.assess()
        with self.assertRaises(UserError):self.c.activate(0,'f'*64)

    def test_activation_once_cancel_and_certificate_binding(self):
        self.open();self.assess(); item=self.c.get_policy(0); cert=self.c.activate(0,item['receipt_hash'])
        with self.assertRaises(UserError):self.c.activate(0,item['receipt_hash'])
        with self.assertRaises(UserError):self.c.decide(0,'0'*64,1)
        with self.assertRaises(UserError):self.c.decide(0,cert,True)
        self.open();self.c.cancel(1)
        with self.assertRaises(UserError):self.assess(1)

    def test_full_receipt_binding_and_semantic_disagreement(self):
        self.open();self.r.mutate=lambda value:{**value,'inspected_bytes':1}
        with self.assertRaises(AssertionError):self.assess()
        self.assertEqual(self.c.get_policy(0)['attempts'],0)
        self.r.mutate=None;self.r.second={'labels':['DENY']*4,'closed_world':'COMPLETE'}
        with self.assertRaises(AssertionError):self.assess()
        self.assertEqual(self.c.get_policy(0)['attempts'],0)

    def test_complete_prompt_and_closed_world_guard(self):
        self.open();self.r.output={'labels':['ALLOW']*4,'closed_world':'UNCERTAIN'}
        result=self.assess();self.assertEqual(result['decision'],'UNRESOLVED')
        item=self.c.get_policy(0);prompt=self.r.prompts[0]
        self.assertEqual(result['inspected_bytes'],len(prompt.encode('utf-8')))
        self.assertFalse(result['truncated']);self.assertIn('exactly 4 strings',prompt)
        self.assertEqual(self.m.scenarios(item['locked']['flags'])[-1]['values'],{'tests':True,'blocker':True})

if __name__=='__main__':unittest.main()
