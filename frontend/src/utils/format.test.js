// Pure-helper tests. No test framework is installed for the frontend: these run on Node's own
// runner, `npm test` in frontend/ (node --test), and need no node_modules.
import assert from 'node:assert/strict'
import test from 'node:test'

import { aiSummary, countByRisk, currentFindings, isImported, snapshotAnalysisIds } from './format.js'

// The shape the backend writes since audit F-19 (taken from a real analysis run).
const CURRENT = {
  attempted: 5, completed: 5, failed: 0, unavailable: 0, skipped_by_limit: 8,
  limit: 5, model: 'llama3.2:3b', note: '8 finding(s) not analysed: per-run limit of 5 reached',
}

test('reads the current F-19 counter keys', () => {
  const ai = aiSummary(CURRENT)
  assert.deepEqual(
    { attempted: ai.attempted, completed: ai.completed, failed: ai.failed, unavailable: ai.unavailable, skipped: ai.skipped },
    { attempted: 5, completed: 5, failed: 0, unavailable: 0, skipped: 8 },
  )
  assert.equal(ai.limit, 5)
  assert.equal(ai.model, 'llama3.2:3b')
  assert.equal(ai.note, CURRENT.note)
  assert.equal(ai.hasCounters, true)
})

test('zero counters are kept, not dropped as missing', () => {
  const ai = aiSummary({ attempted: 0, completed: 0, failed: 0, unavailable: 0, skipped_by_limit: 0, note: 'no findings' })
  assert.equal(ai.completed, 0)
  assert.equal(ai.skipped, 0)
  assert.equal(ai.hasCounters, true) // so the breakdown row renders "0 / 0 / 0" rather than "—"
  assert.equal(ai.note, 'no findings')
})

test('falls back to the pre-F-19 keys on older rows', () => {
  const ai = aiSummary({ analyzed: 3, failed: 1, skipped: 2, model: 'llama3.2:3b' })
  assert.equal(ai.attempted, 3)
  assert.equal(ai.completed, 3) // older rows had no separate completed count
  assert.equal(ai.failed, 1)
  assert.equal(ai.skipped, 2)
  assert.equal(ai.hasCounters, true)
})

test('current keys win over a stale duplicate', () => {
  const ai = aiSummary({ ...CURRENT, analyzed: 99, skipped: 99 })
  assert.equal(ai.attempted, 5)
  assert.equal(ai.skipped, 8)
})

test('a missing or malformed summary reports no counters', () => {
  for (const input of [undefined, null, {}, 'nope', { model: 'llama3.2:3b' }]) {
    const ai = aiSummary(input)
    assert.equal(ai.hasCounters, false, `input: ${JSON.stringify(input)}`)
    assert.equal(ai.attempted, undefined)
    assert.equal(ai.note, null)
  }
})

test('current findings come from each repository\'s newest completed analysis', () => {
  const analyses = [
    { analysis_id: 1, repository_id: 1, status: 'COMPLETED' },
    { analysis_id: 3, repository_id: 1, status: 'COMPLETED' },
    { analysis_id: 4, repository_id: 1, status: 'RUNNING' },
    { analysis_id: 2, repository_id: 2, status: 'FAILED' },
  ]
  assert.deepEqual([...snapshotAnalysisIds(analyses)], [3])
  const findings = [
    { finding_id: 1, analysis_id: 1, risk_level: 'HIGH' },
    { finding_id: 2, analysis_id: 3, risk_level: 'LOW', affected_components: ['src'] },
    { finding_id: 3, analysis_id: 3, risk_level: 'CRITICAL', affected_components: [] },
  ]
  const current = currentFindings(findings, analyses)
  assert.deepEqual(current.map((f) => f.finding_id), [3, 2])
  assert.deepEqual(countByRisk(current), { CRITICAL: 1, LOW: 1 })
  assert.equal(isImported(current[0]), false)
  assert.equal(isImported(current[1]), true)
})
