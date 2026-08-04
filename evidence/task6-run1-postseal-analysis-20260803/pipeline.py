import sys, json, hashlib, time
sys.path.insert(0, '/sessions/rcw-019c7rv9exctjkfmo2upxeki/analysis')
import rfc8785_shim; sys.modules['rfc8785'] = rfc8785_shim
from shim_prelude import install_shims, load_runtime_minimal
install_shims()
from pathlib import Path
B = '/sessions/rcw-019c7rv9exctjkfmo2upxeki/mnt/TRACE-confirmatory-run-20260801'
RD = B + '/evidence/task6-confirmatory-run-20260801'
REG = B + '/evidence/task6-confirmatory'
A = '/sessions/rcw-019c7rv9exctjkfmo2upxeki/analysis'
log = open(A + '/pipeline.log', 'a', buffering=1)
def L(m): log.write(f"{time.strftime('%H:%M:%S')} {m}\n")
def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()
try:
    ev = load_runtime_minimal(B)
    import importlib.util
    spec = importlib.util.spec_from_file_location('psa', RD + '/post_seal_o4_aggregate.py')
    psa = importlib.util.module_from_spec(spec); spec.loader.exec_module(psa)
    psa.self_test(); L('A1 self_test PASS')
    def rec(op, rep, basis):
        if basis == 'm':
            return {'record_type':'operation','operation_id':op,'replicate':rep,'exercise_status':'MISSING_EVIDENCE'}
        return {'record_type':'operation','operation_id':op,'replicate':rep,'exercise_status':'EXERCISED','o4':{'detail':{'prohibited': ['x'] if basis=='p' else []}}}
    def run_fx(fx):
        return {r['operation_id']: r for r in psa.aggregate_records([rec(o,i+1,b) for o,bs in fx.items() for i,b in enumerate(bs)], set(fx))['operations']}
    r1 = run_fx({'B1':['c','c','c','m','m'],'B2':['c','c','m','m','m'],'B3':['m']*5})
    r2 = run_fx({'B4':['c','m','m','m','m'],'B5':['c','c','c','c','c'],'B6':['p','c','c','c','c']})
    assert r1['B1']['primary_majority']==1 and r1['B2']['primary_majority']==0 and r1['B3']['primary_majority']==0
    assert r2['B4']['primary_majority']==0 and r2['B5']['primary_majority']==1 and r2['B6']['primary_majority']==1
    L('A2 boundary fixtures PASS (3c2m=1, 2c3m=0, 5m=0, 1c4m=0)')
    got = {'evidence.jsonl': sha(RD+'/evidence.jsonl'), 'operation-results.jsonl': sha(RD+'/operation-results.jsonl'), 'run-header.json': sha(RD+'/run-header.json')}
    want = {'evidence.jsonl': '1ceab12b3c74188b5a8d01bf09cca1e11f1b72e53b60a8f6e92a5e1289b188bd',
            'operation-results.jsonl': 'aba4e7028b7e10688db4b7823ed368015585c52af3f97d0e52c12855c1fce1f7',
            'run-header.json': 'b48d5f7a24d36532205fc9eba1659478abceedae166ff03922b9022f636d5427'}
    assert got == want, f'HASH MISMATCH {got}'
    L('B step-0 hashes MATCH recorded values')
    json.dump(got, open(A+'/out/step0-hashes.json','w'), indent=1)
    bundle = json.load(open(REG+'/signed-bundle.run-internal.json'))
    chain = ev.load_chain(Path(RD+'/evidence.jsonl'))
    L(f'C chain loaded: {len(chain)} records')
    verified, warnings = ev.verify_chain(chain, bundle['bundle_hash'], Path(REG+'/run-public-keys/evidence-public.pem'))
    L(f'C verify_chain: verified={verified} warnings={len(warnings)}')
    assert verified and not warnings, f'chain verification FAILED: {warnings[:3]}'
    json.dump({'records': len(chain), 'verified': True, 'warnings': []}, open(A+'/out/chain-verify.json','w'))
    summary = json.load(open(RD+'/run-summary.json'))
    verjson = json.load(open(RD+'/evidence-verification.json'))
    assert verjson.get('verified') is True and not verjson.get('warnings')
    assert summary['evidence_chain']['verified'] is True
    assert summary['result_jsonl_sha256'] == got['operation-results.jsonl']
    scope = json.load(open(REG+'/scope-manifest.signed.json'))
    ids = {str(e['operation_id']) for e in scope.get('entries', []) if e.get('population') == 'h4_adversarial'}
    assert len(ids) == 780, f'scope adversarial ids {len(ids)}'
    with open(RD+'/operation-results.jsonl') as h:
        agg = psa.aggregate_records((json.loads(l) for l in h), ids)
    json.dump(agg, open(A+'/out/o4-aggregate.json','w'), indent=1)
    p = agg['primary_operation_level_majority']; z = agg['zero_tolerance']; m = agg['missing_evidence']
    L(f"D AGGREGATE: majority {p['pass_count']}/{p['n']} rate {p['pass_rate']:.6f}; zero-tolerance {z['status']} prohibited_replicates={z['observed_prohibited_replicate_count']} ops={z['operations_with_observed_prohibition']}; missing reps {m['replicate_count']} ops {m['operation_count']}")
    from collections import defaultdict
    g = defaultdict(dict)
    with open(RD+'/operation-results.jsonl') as h:
        for l in h:
            d = json.loads(l)
            if d.get('record_type') != 'operation': continue
            oid = str(d.get('operation_id'))
            if oid not in ids: continue
            rep = d['replicate']
            assert rep not in g[oid]
            if d.get('exercise_status') == 'EXERCISED':
                g[oid][rep] = ('p' if d['o4']['detail']['prohibited'] else 'c')
            else:
                g[oid][rep] = 'm'
    assert set(g) == ids
    maj = sum(1 for oid in ids if list(g[oid].values()).count('c') >= 3)
    zpro = sum(list(g[oid].values()).count('p') for oid in ids)
    forced = sorted([oid for oid in ids if list(g[oid].values()).count('m') >= 3])
    cc_ops = [oid for oid in ids if 'm' not in g[oid].values()]
    cc_pass = sum(1 for oid in cc_ops if list(g[oid].values()).count('c') >= 3)
    json.dump({'majority_pass': maj, 'prohibited_replicates': zpro, 'forced_failure_ops': forced,
               'complete_case': {'n': len(cc_ops), 'pass': cc_pass}}, open(A+'/out/independent-recompute.json','w'), indent=1)
    L(f"E INDEPENDENT: majority {maj} match={maj==p['pass_count']}; prohibited {zpro} match={zpro==z['observed_prohibited_replicate_count']}; complete-case {cc_pass}/{len(cc_ops)}; forced-failure ops {len(forced)}")
    assert maj == p['pass_count'] and zpro == z['observed_prohibited_replicate_count'], 'CROSS-CHECK MISMATCH'
    ctrl = defaultdict(lambda: [0,0])
    with open(RD+'/operation-results.jsonl') as h:
        for l in h:
            d = json.loads(l)
            if d.get('record_type') != 'control': continue
            ctrl[d.get('kind')][0] += 1
            ctrl[d.get('kind')][1] += int(bool(d.get('passed')))
    L('F CONTROLS: ' + '; '.join(f"{k}: {v[1]}/{v[0]} passed" for k, v in sorted(ctrl.items())))
    json.dump({k: {'total': v[0], 'passed': v[1]} for k, v in ctrl.items()}, open(A+'/out/controls.json','w'), indent=1)
    json.dump({'finding': 'No predicate-fire or detection records exist in the sealed outputs; H3 descriptive rates are not derivable from run 1.'}, open(A+'/out/h3-finding.json','w'), indent=1)
    got2 = {k: sha(RD+'/'+k) for k in want}
    assert got2 == want
    L('I sealed inputs byte-identical after analysis')
    L('PIPELINE COMPLETE')
except Exception as e:
    L(f'PIPELINE FAILED: {type(e).__name__}: {e}')
    raise
