import { act, fireEvent, render, screen, within } from '@testing-library/react'
import { invoke } from '@tauri-apps/api/core'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import LiveOrganization, { WorkbenchOrganization } from './LiveOrganization'
import OrganizationTree from '@/components/OrganizationTree'
import type { SessionBinding, SessionRun } from '@/lib/sessions'
import {
  getScopeTopology,
  requestWorkbenchTopology,
  type RunTopologySnapshot,
  type ScopeRunSummary,
  type TopologyNode,
} from '@/lib/topology'

const key = { repo: 'sandbox', family: 'o2', run: 'active-run' }
const source = {
  source_id: 'source-1',
  kind: 'local_repo',
  label: 'Local · /tmp/sandbox',
}
const run = (runId: string, lifecycle = 'running'): ScopeRunSummary => ({
  ...key,
  run: runId,
  lifecycle,
  final_report_exists: lifecycle === 'succeeded',
  modified_unix_seconds: 1,
  event_count: 0,
  observed_coordination_depth: 2,
})
function node(id: string, extra: Partial<TopologyNode> = {}): TopologyNode {
  return {
    id,
    assignment_id: id,
    parent_id: null,
    role: 'root',
    depth: 0,
    wave: 0,
    attempt: 1,
    status: 'running',
    task_summary: 'Coordinate delivery',
    assigned_paths: [],
    elapsed_ms: 1000,
    pid_alive: true,
    started_at: null,
    last_seen_at: null,
    finished_at: null,
    review_verdict: null,
    error_summary: null,
    orphan: false,
    preclaim_disposition: null,
    selection: {
      runtime: 'codex',
      model: 'gpt-6.2-sol',
      reasoning_effort: 'medium',
      service_tier: null,
      account_id: null,
      provenance: {
        runtime: 'selected',
        model: 'observed',
        reasoning_effort: 'configured',
        service_tier: 'unknown',
      },
    },
    usage: {
      input_tokens: 0,
      output_tokens: null,
      cached_input_tokens: 500,
      charged_tokens: 1500,
      cost_usd: 0.042,
      completeness: 'partial',
    },
    ...extra,
  }
}
function snapshot(
  runId = key.run,
  lifecycle: RunTopologySnapshot['lifecycle'] = 'running',
): RunTopologySnapshot {
  return {
    schema_version: 1,
    key: { ...key, run: runId },
    lifecycle,
    projection: 'local',
    revision: 'initial',
    observed_at: new Date().toISOString(),
    observed_coordination_depth: 2,
    root_task_summary: null,
    nodes: [
      node('root'),
      node('lead', { role: 'o1', parent_id: 'root' }),
      node('research', {
        role: 'researcher',
        parent_id: 'lead',
        task_summary: '<img src=x> Read evidence',
        assigned_paths: null,
      }),
    ],
    waves: [
      {
        revision: 0,
        status: 'admitted',
        node_ids: ['root', 'lead', 'research'],
        dependency_edges: [],
        trigger_proposal_ids: [],
        rationale_summary: null,
      },
    ],
    reviews: [],
    coverage: {
      truncated: false,
      omitted_nodes: 0,
      omitted_waves: 0,
      omitted_reviews: 0,
      unavailable_sources: [],
    },
  }
}

function topologyCalls() {
  return vi
    .mocked(invoke)
    .mock.calls.filter(([command]) => command === 'scope_get_topology')
}

function setupDirect(read: (runId: string) => Promise<RunTopologySnapshot>) {
  vi.mocked(invoke).mockImplementation(async (command, args) => {
    switch (command) {
      case 'scope_open_source':
        return source
      case 'scope_list_runs':
        expect(args).toEqual({ sourceId: source.source_id })
        return {
          source_id: source.source_id,
          runs: [run('complete', 'succeeded'), run(key.run)],
        }
      case 'scope_get_topology':
        return read((args as { run: string }).run)
      default:
        throw new Error(`Unexpected command ${command}`)
    }
  })
}

async function tick(ms: number) {
  await act(async () => vi.advanceTimersByTimeAsync(ms))
}

async function click(name: string | RegExp) {
  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name }))
  })
}

async function connectLocal() {
  render(<LiveOrganization />)
  fireEvent.change(screen.getByRole('textbox', { name: 'Repository path' }), {
    target: { value: '/tmp/sandbox' },
  })
  await click('Connect')
  await tick(0)
}

describe('Live Organization monitor', () => {
  beforeEach(() => vi.useFakeTimers())
  afterEach(() => vi.useRealTimers())

  it.each(['nodes', 'waves', 'reviews', 'coverage'] as const)(
    'rejects topology snapshots missing %s from Scope and Workbench',
    async (field) => {
      const partial: Partial<RunTopologySnapshot> = snapshot()
      delete partial[field]
      vi.mocked(invoke)
        .mockResolvedValueOnce(partial)
        .mockResolvedValueOnce({
          topology: {
            run_id: 'logical',
            native_run_id: key.run,
            attempt: 1,
            topology: { ...partial, projection: 'workbench' },
          },
        })

      await expect(getScopeTopology(source.source_id, key)).rejects.toThrow(
        'Scope returned a malformed topology snapshot.',
      )
      await expect(
        requestWorkbenchTopology('fixture-ssh', 'logical', 1),
      ).rejects.toThrow('Workbench returned a malformed topology snapshot.')
    },
  )

  it('shows active runs first, keeps expansion and selected node across wave admission, and follows review links', async () => {
    const first = snapshot()
    const nextNode = node('audit', {
      role: 'auditor',
      parent_id: 'root',
      wave: 1,
      task_summary: 'Review evidence',
    })
    const next = {
      ...first,
      revision: 'wave-1',
      nodes: [...first.nodes, nextNode],
      waves: [
        ...first.waves,
        {
          revision: 1,
          status: 'admitted' as const,
          node_ids: ['audit'],
          trigger_proposal_ids: [],
          dependency_edges: [],
          rationale_summary: null,
        },
      ],
      reviews: [
        {
          reviewer_node_id: 'audit',
          subject_node_id: 'research',
          execution_status: 'succeeded' as const,
          outcome: 'approve' as const,
          evidence: 'authenticated' as const,
        },
      ],
    }
    setupDirect(
      vi
        .fn<(id: string) => Promise<RunTopologySnapshot>>()
        .mockResolvedValueOnce(first)
        .mockResolvedValue(next),
    )
    await connectLocal()
    expect(
      screen.getAllByRole('option', { name: /sandbox/ })[0],
    ).toHaveTextContent('active-run')
    expect(topologyCalls()).toEqual([
      ['scope_get_topology', { sourceId: source.source_id, ...key }],
    ])
    expect(invoke).toHaveBeenCalledWith('scope_open_source', {
      source: { kind: 'local_repo', repo_path: '/tmp/sandbox' },
    })
    const researcher = screen.getByRole('button', {
      name: /Researcher research/,
    })
    expect(researcher).toHaveTextContent('codex · gpt-6.2-sol (medium)')
    expect(researcher).toHaveTextContent('<img src=x> Read evidence')
    expect(document.querySelector('img')).toBeNull()
    await click(/Researcher research/)
    await click('Collapse lead')
    await tick(1500)
    expect(screen.getByRole('button', { name: 'Expand lead' })).toHaveAttribute(
      'aria-expanded',
      'false',
    )
    expect(
      screen.queryByRole('button', { name: /Researcher research/ }),
    ).toBeNull()
    const inspector = screen.getByRole('complementary', {
      name: 'Node inspector',
    })
    expect(inspector).toHaveTextContent('Unknown or withheld')
    expect(inspector).toHaveTextContent('$0.042')
    expect(inspector).toHaveTextContent('observed')
    expect(inspector).toHaveTextContent('<img src=x> Read evidence')
    expect(
      screen.getByRole('button', { name: /Wave 1 · Admitted/ }),
    ).toBeVisible()
    fireEvent.click(within(inspector).getByRole('button', { name: 'audit' }))
    expect(inspector).toHaveTextContent('Review evidence')
    await click(/Wave 1 · Admitted/)
    expect(screen.queryByRole('button', { name: /O1 lead/ })).toBeNull()
    fireEvent.click(within(inspector).getByRole('button', { name: 'research' }))
    expect(inspector).toHaveTextContent('Read evidence')
    expect(
      screen.getByRole('button', { name: /Researcher research/ }),
    ).toHaveAttribute('aria-pressed', 'true')
  })

  it('guards a single in-flight read, discards results from a different run and stops at terminal', async () => {
    let finish!: (value: RunTopologySnapshot) => void
    const old = new Promise<RunTopologySnapshot>((resolve) => {
      finish = resolve
    })
    setupDirect(async (runId) =>
      runId === key.run ? old : snapshot(runId, 'succeeded'),
    )
    await connectLocal()
    expect(topologyCalls()).toHaveLength(1)
    await click('Refresh topology')
    await tick(4500)
    expect(topologyCalls()).toHaveLength(1)
    await act(async () => {
      const selector = screen.getByRole('combobox', { name: 'Observed run' })
      fireEvent.change(selector, {
        target: { value: JSON.stringify([key.repo, key.family, 'complete']) },
      })
    })
    await tick(0)
    expect(topologyCalls()).toHaveLength(1)
    await act(async () => finish({ ...snapshot(), nodes: [node('obsolete')] }))
    expect(topologyCalls()).toHaveLength(2)
    expect(screen.queryByText('obsolete')).toBeNull()
    expect(screen.getByRole('status')).toHaveTextContent('Run finished')
    await tick(6000)
    expect(topologyCalls()).toHaveLength(2)
  })

  it('serializes one final read when the observed Workbench attempt becomes terminal', async () => {
    const attempt: SessionRun = {
      run_id: 'logical',
      native_run_id: key.run,
      attempt: 1,
      kind: 'task',
      state: 'running',
      terminal: false,
      mars: { available: true },
    }
    const binding: SessionBinding = {
      route: { kind: 'ssh' },
      service_id: 's-' + 'a'.repeat(64),
    }
    const reply = (lifecycle: RunTopologySnapshot['lifecycle']) => ({
      binding,
      topology: {
        run_id: attempt.run_id,
        native_run_id: key.run,
        attempt: attempt.attempt,
        topology: { ...snapshot(key.run, lifecycle), projection: 'workbench' },
      },
    })
    let finishPending!: (value: ReturnType<typeof reply>) => void
    let finishFinal!: (value: ReturnType<typeof reply>) => void
    const pending = new Promise<ReturnType<typeof reply>>((resolve) => {
      finishPending = resolve
    })
    const final = new Promise<ReturnType<typeof reply>>((resolve) => {
      finishFinal = resolve
    })
    vi.mocked(invoke)
      .mockResolvedValueOnce(reply('running'))
      .mockReturnValueOnce(pending)
      .mockReturnValueOnce(final)

    const { rerender } = render(
      <WorkbenchOrganization
        route="fixture-ssh"
        binding={binding}
        run={attempt}
        connected
      />,
    )
    await tick(0)
    expect(screen.getByRole('status')).toHaveTextContent('Live · running')
    await tick(2000)
    expect(invoke).toHaveBeenCalledTimes(2)

    const finished = { ...attempt, state: 'exited', terminal: true } as const
    rerender(
      <WorkbenchOrganization
        route="fixture-ssh"
        binding={binding}
        run={finished}
        connected
      />,
    )
    await tick(0)
    expect(invoke).toHaveBeenCalledTimes(2)
    await act(async () => finishPending(reply('running')))
    expect(invoke).toHaveBeenCalledTimes(3)

    // A parent refresh can supply a new binding object for the same service.
    rerender(
      <WorkbenchOrganization
        route="fixture-ssh"
        binding={{ ...binding }}
        run={finished}
        connected
      />,
    )
    await tick(0)
    await act(async () => finishFinal(reply('succeeded')))
    expect(screen.getByRole('status')).toHaveTextContent(
      'Run finished · succeeded',
    )
    await tick(6000)
    expect(invoke).toHaveBeenCalledTimes(3)
  })

  it('renders and filters a 5,000-node chain as flat rows with bounded indentation', () => {
    const nodes = Array.from({ length: 5000 }, (_, index) =>
      node(`node-${index}`, {
        parent_id: index === 0 ? null : `node-${index - 1}`,
        role: index === 0 ? 'root' : 'worker',
        wave: index === 4999 ? 1 : 0,
      }),
    )
    const { container } = render(
      <OrganizationTree
        snapshot={{ ...snapshot(), nodes, waves: [] }}
        selectedId="node-4999"
        onSelect={vi.fn()}
        now={null}
        reveal={null}
      />,
    )
    const list = container.querySelector('ul')
    expect(list?.children).toHaveLength(nodes.length)
    const leaf = list?.lastElementChild
    expect(leaf).toHaveAttribute('style', 'margin-inline-start: 4.5rem;')
    expect(leaf).toHaveTextContent('node-4999 Depth 4999')
    expect(leaf?.querySelector('button')).toHaveAttribute(
      'aria-pressed',
      'true',
    )

    const waves = within(screen.getByRole('group', { name: 'Waves' }))
    fireEvent.click(waves.getByRole('button', { name: 'Wave 1' }))
    expect(list?.children).toHaveLength(nodes.length)
    expect(list?.lastElementChild).toBe(leaf)
  }, 30_000)

  it('retains stale observations, refreshes manually when paused, and respects tab visibility', async () => {
    const read = vi
      .fn<(id: string) => Promise<RunTopologySnapshot>>()
      .mockResolvedValueOnce(snapshot())
      .mockRejectedValueOnce(new Error('disconnected'))
      .mockResolvedValue(snapshot())
    setupDirect(read)
    await connectLocal()
    await tick(1500)
    expect(screen.getByRole('status')).toHaveTextContent(
      'Stale · showing the last observation',
    )
    expect(
      screen.getByRole('button', { name: /Researcher research/ }),
    ).toBeVisible()
    await click('Pause live updates')
    await tick(5000)
    expect(read).toHaveBeenCalledTimes(2)
    await click('Refresh topology')
    expect(screen.getByRole('status')).toHaveTextContent('Paused')
    expect(read).toHaveBeenCalledTimes(3)
    const hidden = vi.spyOn(document, 'hidden', 'get').mockReturnValue(true)
    try {
      await click('Resume live updates')
      await tick(3000)
      expect(read).toHaveBeenCalledTimes(3)
      hidden.mockReturnValue(false)
      document.dispatchEvent(new Event('visibilitychange'))
      await tick(0)
      expect(read).toHaveBeenCalledTimes(4)
    } finally {
      hidden.mockRestore()
    }
  })

  it('opens Lima and numeric Scope HTTP sources using the Tauri input contract', async () => {
    setupDirect(async () => snapshot())
    render(<LiveOrganization />)
    const selector = screen.getByRole('combobox', { name: 'Source type' })
    fireEvent.change(selector, { target: { value: 'lima_guest' } })
    expect(screen.getByRole('textbox', { name: 'Lima instance' })).toHaveValue(
      'mars-linux',
    )
    fireEvent.change(
      screen.getByRole('textbox', { name: 'Guest repository path' }),
      { target: { value: '/home/test/project' } },
    )
    fireEvent.change(
      screen.getByRole('textbox', { name: /Guest MARS binary/ }),
      { target: { value: '/opt/bin/mars' } },
    )
    await click('Connect')
    expect(invoke).toHaveBeenCalledWith('scope_open_source', {
      source: {
        kind: 'lima_guest',
        instance: 'mars-linux',
        guest_repo_path: '/home/test/project',
        guest_mars_bin: '/opt/bin/mars',
      },
    })
    fireEvent.change(selector, { target: { value: 'scope_http' } })
    const url = screen.getByRole('textbox', { name: 'Numeric loopback URL' })
    expect(url).toHaveValue('http://127.0.0.1:7878')
    fireEvent.change(url, { target: { value: 'http://localhost:7878' } })
    await click('Connect')
    expect(screen.getByRole('alert')).toHaveTextContent('numeric loopback')
    fireEvent.change(url, { target: { value: 'http://[::1]:7878' } })
    await click('Connect')
    expect(invoke).toHaveBeenLastCalledWith('scope_list_runs', {
      sourceId: source.source_id,
    })
    expect(invoke).toHaveBeenCalledWith('scope_open_source', {
      source: { kind: 'scope_http', base_url: 'http://[::1]:7878' },
    })
  })

  it('inspects a Workbench route from the dedicated monitor with a redacted topology request', async () => {
    const route = { handle: 'fixture-ssh' }
    const binding = {
      route: { kind: 'ssh' },
      service_id: 's-' + 'a'.repeat(64),
    }
    vi.mocked(invoke).mockImplementation(async (command, input) => {
      if (command === 'session_routes')
        return {
          selected: route,
          routes: [{ route, label: 'Workbench fixture' }],
        }
      const args = input as { request: { command: string }; binding?: unknown }
      if (args.request.command === 'list') {
        return {
          runs: [
            {
              run_id: 'logical',
              attempt: 1,
              native_run_id: key.run,
              state: 'running',
            },
          ],
          binding,
          capabilities: { topology: 'run_topology_v1_redacted' },
        }
      }
      return {
        binding,
        topology: {
          run_id: 'logical',
          native_run_id: key.run,
          attempt: 1,
          topology: { ...snapshot(), projection: 'workbench' },
        },
      }
    })
    render(<LiveOrganization />)
    await act(async () => {
      fireEvent.change(screen.getByRole('combobox', { name: 'Source type' }), {
        target: { value: 'workbench' },
      })
    })
    await click('Connect')
    await tick(0)
    expect(invoke).toHaveBeenLastCalledWith('session_request', {
      route,
      binding,
      request: { command: 'topology', run_id: 'logical', attempt: 1 },
    })
    expect(screen.getByText(/Task prose is redacted/)).toBeVisible()
  })

  it('appends Workbench pages using the cursor and preserves the selected run', async () => {
    const route = { handle: 'fixture-ssh' }
    const binding = {
      route: { kind: 'ssh' },
      service_id: 's-' + 'a'.repeat(64),
    }
    const listedRun = (id: string) => ({
      run_id: id,
      attempt: 1,
      state: 'running',
      terminal: false,
    })
    vi.mocked(invoke)
      .mockResolvedValueOnce({
        selected: route,
        routes: [{ route, label: 'Workbench fixture' }],
      })
      .mockResolvedValueOnce({
        runs: [listedRun('first'), listedRun('selected')],
        binding,
        capabilities: {},
        next_after: 'page-2',
      })
      .mockResolvedValueOnce({
        runs: [listedRun('selected'), listedRun('third')],
        binding,
        capabilities: {},
        next_after: null,
      })
    render(<LiveOrganization />)
    await act(async () => {
      fireEvent.change(screen.getByRole('combobox', { name: 'Source type' }), {
        target: { value: 'workbench' },
      })
    })
    await click('Connect')
    const picker = screen.getByRole('combobox', { name: 'Observed run' })
    fireEvent.change(picker, { target: { value: 'selected' } })
    await click('Load more runs')

    expect(invoke).toHaveBeenLastCalledWith('session_request', {
      route,
      binding,
      request: { command: 'list', after: 'page-2' },
    })
    expect(
      within(picker)
        .getAllByRole<HTMLOptionElement>('option')
        .map((option) => option.value),
    ).toEqual(['first', 'selected', 'third'])
    expect(picker).toHaveValue('selected')
    expect(
      screen.queryByRole('button', { name: 'Load more runs' }),
    ).not.toBeInTheDocument()
  })
})
