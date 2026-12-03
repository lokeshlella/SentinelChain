// Account rules shown in the forms must match the backend (app/services/auth/service.py).
import assert from 'node:assert/strict'
import test from 'node:test'

import { emailProblem, initials, nameProblem, passwordProblem, passwordStrength, sessionIsValid } from './auth.js'

test('passwords need 8+ characters with a letter and a number', () => {
  assert.equal(passwordProblem('sentinel123'), null)
  assert.match(passwordProblem('short1'), /at least 8/)
  assert.match(passwordProblem('lettersonly'), /letter and one number/)
  assert.match(passwordProblem('1234567890'), /letter and one number/)
  assert.match(passwordProblem('a1'.repeat(65)), /at most 128/)
})

test('strength grows with length and character variety', () => {
  assert.equal(passwordStrength(''), 0)
  assert.equal(passwordStrength('abc'), 1)
  assert.equal(passwordStrength('sentinel1'), 2)
  assert.equal(passwordStrength('sentinel123'), 3)
  assert.equal(passwordStrength('Sentinel-Chain-2026'), 4)
})

test('email and name checks', () => {
  assert.equal(emailProblem(' lokesh@example.com '), null)
  assert.ok(emailProblem(''))
  assert.ok(emailProblem('not-an-email'))
  assert.equal(nameProblem('Lokesh Lella'), null)
  assert.ok(nameProblem(' L '))
})

test('initials for the avatar', () => {
  assert.equal(initials('Lokesh Lella'), 'LL')
  assert.equal(initials('  manas  '), 'M')
  assert.equal(initials(''), '?')
})

test('a stored session expires with its token', () => {
  const now = Date.parse('2026-12-03T12:00:00Z')
  assert.equal(sessionIsValid({ token: 't', expires_at: '2026-12-03T13:00:00Z' }, now), true)
  assert.equal(sessionIsValid({ token: 't', expires_at: '2026-12-03T11:00:00Z' }, now), false)
  assert.equal(sessionIsValid({ expires_at: '2026-12-03T13:00:00Z' }, now), false)
  assert.equal(sessionIsValid(null, now), false)
})
