import { beforeEach, describe, expect, it } from 'vitest'
import {
  readPending,
  savePending,
  type PlanningAnswer,
  type SessionBinding,
} from '@/lib/sessions'

const digest = 'a'.repeat(64)
const hostBroker = {
  provider_id: 'claude-code' as const,
  binding_sha256: digest,
}
const limaBinding: SessionBinding = {
  route: { kind: 'lima', instance: 'mars-linux' },
  service_id: 's-' + 'c'.repeat(64),
}
const sshBinding: SessionBinding = {
  route: { kind: 'ssh' },
  service_id: 's-' + 'd'.repeat(64),
}
const wslBinding: SessionBinding = {
  route: { kind: 'wsl', distribution: 'Ubuntu' },
  service_id: 's-' + 'e'.repeat(64),
}
const validScope: PlanningAnswer = {
  confirmed: true,
  paths: ['src/lib.rs'],
  verification_target: 'src/lib.rs',
  task: 'Implement scoped fix',
}

describe('readPending host_broker validation', () => {
  beforeEach(() => localStorage.clear())

  it('preserves host_broker on valid task and unscoped issue Lima starts', () => {
    savePending(
      {
        command: 'start',
        request_id: 'req-task-1',
        task: 'Fix parser',
        host_broker: hostBroker,
      },
      limaBinding,
    )
    expect(readPending()).toEqual({
      command: 'start',
      request_id: 'req-task-1',
      task: 'Fix parser',
      host_broker: hostBroker,
    })

    savePending(
      {
        command: 'start',
        request_id: 'req-issue-1',
        issue: { owner: 'Meta-Develop', repo: 'mars', number: 1218 },
        host_broker: hostBroker,
      },
      limaBinding,
    )
    expect(readPending()).toEqual({
      command: 'start',
      request_id: 'req-issue-1',
      issue: { owner: 'Meta-Develop', repo: 'mars', number: 1218 },
      host_broker: hostBroker,
    })
  })

  it('refuses host_broker combined with a scoped issue start', () => {
    localStorage.setItem(
      'mars.sessions.v1.pending',
      JSON.stringify({
        command: 'start',
        request_id: 'req-scoped-1',
        issue: { owner: 'Meta-Develop', repo: 'mars', number: 1218 },
        scope: validScope,
        host_broker: hostBroker,
        binding: limaBinding,
      }),
    )
    expect(() => readPending()).toThrow('invalid pending host broker')

    expect(() =>
      savePending(
        {
          command: 'start',
          request_id: 'req-scoped-2',
          issue: { owner: 'Meta-Develop', repo: 'mars', number: 1218 },
          scope: validScope,
          host_broker: hostBroker,
        },
        limaBinding,
      ),
    ).toThrow('invalid pending host broker')
  })

  it('refuses host_broker on non-Lima routes (ssh and wsl)', () => {
    for (const nonLima of [sshBinding, wslBinding]) {
      localStorage.setItem(
        'mars.sessions.v1.pending',
        JSON.stringify({
          command: 'start',
          request_id: 'req-non-lima',
          task: 'Fix parser',
          host_broker: hostBroker,
          binding: nonLima,
        }),
      )
      expect(() => readPending()).toThrow('invalid pending host broker')

      expect(() =>
        savePending(
          {
            command: 'start',
            request_id: 'req-non-lima',
            task: 'Fix parser',
            host_broker: hostBroker,
          },
          nonLima,
        ),
      ).toThrow('invalid pending host broker')
    }
  })
})
