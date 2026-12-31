import { act, fireEvent, render, screen, within } from '@testing-library/react'
import { invoke } from '@tauri-apps/api/core'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import LiveOrganization, { WorkbenchOrganization } from './LiveOrganization'
import OrganizationTree from '@/components/OrganizationTree'
import type { SessionBinding, SessionRun } from '@/lib/sessions'
import {
  getScopeTopology,
  requestWorkbenchTopology,
  type DiscoveredProject,
  type DiscoveredRun,
  type DiscoveredRunsResponse,
  type RunTopologySnapshot,
  type TopologyNode,
  type WatchedProject,
} from '@/lib/topology'

const key = { repo: 'sandbox', family: 'o2', run: 'active-run' }
const source = {
  source_id: 'source-1',
  kind: 'local_repo' as const,
  label: 'Local · /tmp/sandbox',
}

const discoveredRun = (
  runId: string,
  lifecycle = 'running',
  overrides: Partial<DiscoveredRun> = {},
): DiscoveredRun => ({
  source_id: source.source_id,
  source_kind: 'local_repo',
  source_label: source.label,
  project_id: 'local:/tmp/sandbox',
  project_name: 'sandbox',
  ...key,
  run: runId,
  lifecycle,
  final_report_exists: lifecycle === 'succeeded',
  modified_unix_seconds: 100,
  event_count: 12,
  observed_coordination_depth: 2,
  ...overrides,
})

const discoveredProject = (
  overrides: Partial<DiscoveredProject> = {},
): DiscoveredProject => ({
  project_id: 'local:/tmp/sandbox',
  name: 'sandbox',
  location_label: 'Local',
  source_kind: 'local_repo',
  path: '/tmp/sandbox',
  watched: false,
  run_count: 2,
  active_count: 1,
  ...overrides,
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
  repo = key.repo,
): RunTopologySnapshot {
  return {
    schema_version: 1,
    key: { ...key, repo, run: runId },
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

function setupDiscovered(
  read: (runId: string, repo?: string) => Promise<RunTopologySnapshot>,
  options: {
    discovery?: DiscoveredRunsResponse
    watched?: WatchedProject[]
  } = {},
) {
  const discovery: DiscoveredRunsResponse = options.discovery ?? {
    projects: [discoveredProject()],
    runs: [
      discoveredRun('complete', 'succeeded', { modified_unix_seconds: 50 }),
      discoveredRun(key.run, 'running', { modified_unix_seconds: 100 }),
    ],
    warnings: [],
  }
  const watched = options.watched ?? []

  vi.mocked(invoke).mockImplementation(async (command, args) => {
    switch (command) {
      case 'scope_discover_runs':
        return discovery
      case 'scope_list_projects':
        return watched
      case 'session_routes':
        return { selected: null, routes: [] }
      case 'scope_open_source':
        return source
      case 'scope_list_runs':
        expect(args).toEqual({ sourceId: source.source_id })
        return {
          source_id: source.source_id,
          runs: [
            {
              ...key,
              run: 'complete',
              lifecycle: 'succeeded',
              final_report_exists: true,
              modified_unix_seconds: 1,
              event_count: 0,
              observed_coordination_depth: 2,
            },
            {
              ...key,
              run: key.run,
              lifecycle: 'running',
              final_report_exists: false,
              modified_unix_seconds: 2,
              event_count: 0,
              observed_coordination_depth: 2,
            },
          ],
        }
      case 'scope_get_topology': {
        const typed = args as { run: string; repo: string }
        return read(typed.run, typed.repo)
      }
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

async function renderAutoDiscovered() {
  render(<LiveOrganization />)
  await tick(0)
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

  it('auto-discovers runs across multiple projects and environments on mount with no Source type selector', async () => {
    const marsRun = discoveredRun('mars-live-1', 'running', {
      source_id: 'src-lima',
      source_kind: 'lima_guest',
      source_label: 'Lima · mars-linux',
      project_id: 'lima:mars-linux:/home/user.guest/mars',
      project_name: 'Multi-Agent_Runtime_System',
      repo: 'Multi-Agent_Runtime_System',
      modified_unix_seconds: 200,
    })
    const exampleRun = discoveredRun('example-done-1', 'succeeded', {
      source_id: 'src-local',
      source_kind: 'local_repo',
      source_label: 'Local · /Users/example/example-project',
      project_id: 'local:/Users/example/example-project',
      project_name: 'example-project',
      repo: 'example-project',
      modified_unix_seconds: 150,
    })

    setupDiscovered(
      async (runId, repo) =>
        snapshot(
          runId,
          runId === 'mars-live-1' ? 'running' : 'succeeded',
          repo ?? 'Multi-Agent_Runtime_System',
        ),
      {
        discovery: {
          projects: [
            discoveredProject({
              project_id: marsRun.project_id,
              name: marsRun.project_name,
              location_label: 'Lima (mars-linux)',
              source_kind: 'lima_guest',
              run_count: 1,
              active_count: 1,
            }),
            discoveredProject({
              project_id: exampleRun.project_id,
              name: exampleRun.project_name,
              location_label: 'Local',
              source_kind: 'local_repo',
              run_count: 1,
              active_count: 0,
            }),
          ],
          runs: [exampleRun, marsRun],
          warnings: [],
        },
      },
    )

    await renderAutoDiscovered()

    // No "Source type" combobox anywhere!
    expect(screen.queryByRole('combobox', { name: /Source type/i })).toBeNull()
    expect(screen.queryByText('Source type')).toBeNull()

    // Automatically discovered and selected the active Lima run without clicking Connect.
    expect(invoke).toHaveBeenCalledWith('scope_discover_runs')
    expect(topologyCalls()).toEqual([
      [
        'scope_get_topology',
        {
          sourceId: 'src-lima',
          repo: 'Multi-Agent_Runtime_System',
          family: 'o2',
          run: 'mars-live-1',
        },
      ],
    ])

    // Both projects & environments appear in the unified list.
    const runsList = screen.getByRole('list', { name: 'Observed runs' })
    const items = within(runsList).getAllByRole('button')
    expect(items).toHaveLength(2)
    expect(items[0]).toHaveTextContent('Multi-Agent_Runtime_System')
    expect(items[0]).toHaveTextContent('Lima')
    expect(items[0]).toHaveTextContent('mars-live-1')
    expect(items[0]).toHaveAttribute('aria-pressed', 'true')
    expect(items[1]).toHaveTextContent('example-project')
    expect(items[1]).toHaveTextContent('Local')
    expect(items[1]).toHaveTextContent('example-done-1')

    // Filter by specific project: example-project
    const filterGroup = screen.getByRole('group', { name: 'Project filter' })
    await act(async () => {
      fireEvent.click(
        within(filterGroup).getByRole('button', { name: /example-project/ }),
      )
    })
    await tick(0)
    const filteredItems = within(runsList).getAllByRole('button')
    expect(filteredItems).toHaveLength(1)
    expect(filteredItems[0]).toHaveTextContent('example-done-1')
    expect(topologyCalls()).toContainEqual([
      'scope_get_topology',
      {
        sourceId: 'src-local',
        repo: 'example-project',
        family: 'o2',
        run: 'example-done-1',
      },
    ])

    // Back to All projects
    await act(async () => {
      fireEvent.click(
        within(filterGroup).getByRole('button', { name: /All projects/ }),
      )
    })
    expect(within(runsList).getAllByRole('button')).toHaveLength(2)
  })

  it('adds and removes watched project folders via scope_add_project and scope_remove_project', async () => {
    let watched: WatchedProject[] = [
      { path: '/Users/example/repos/alpha', name: 'alpha' },
    ]
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      switch (command) {
        case 'scope_discover_runs':
          return { projects: [], runs: [], warnings: [] }
        case 'scope_list_projects':
          return watched
        case 'scope_add_project': {
          const { repoPath } = args as { repoPath: string }
          const added = {
            path: repoPath,
            name: repoPath.split('/').pop() || repoPath,
          }
          watched = [...watched, added]
          return added
        }
        case 'scope_remove_project': {
          const { repoPath } = args as { repoPath: string }
          watched = watched.filter((project) => project.path !== repoPath)
          return watched
        }
        case 'session_routes':
          return { selected: null, routes: [] }
        default:
          throw new Error(`Unexpected command ${command}`)
      }
    })

    await renderAutoDiscovered()
    await click(/\+ Add project/)

    expect(screen.getByText('/Users/example/repos/alpha')).toBeVisible()

    fireEvent.change(
      screen.getByRole('textbox', { name: 'Project folder path' }),
      { target: { value: '/Users/example/repos/beta' } },
    )
    await click(/^Add$/)
    await tick(0)

    expect(invoke).toHaveBeenCalledWith('scope_add_project', {
      repoPath: '/Users/example/repos/beta',
    })
    expect(screen.getByText('/Users/example/repos/beta')).toBeVisible()

    await click('Remove alpha')
    await tick(0)

    expect(invoke).toHaveBeenCalledWith('scope_remove_project', {
      repoPath: '/Users/example/repos/alpha',
    })
    expect(screen.queryByText('/Users/example/repos/alpha')).toBeNull()
    expect(screen.getByText('/Users/example/repos/beta')).toBeVisible()
  })

  it('stops background discovery polling when paused while a discovery call is in flight', async () => {
    let discoveryCalls = 0
    let resolveInFlight: ((value: DiscoveredRunsResponse) => void) | null = null
    const emptyDiscovery: DiscoveredRunsResponse = {
      projects: [],
      runs: [],
      warnings: [],
    }

    vi.mocked(invoke).mockImplementation(async (command) => {
      switch (command) {
        case 'scope_discover_runs':
          discoveryCalls += 1
          if (discoveryCalls === 1) {
            return new Promise<DiscoveredRunsResponse>((resolve) => {
              resolveInFlight = resolve
            })
          }
          return emptyDiscovery
        case 'scope_list_projects':
          return []
        case 'session_routes':
          return { selected: null, routes: [] }
        default:
          throw new Error(`Unexpected command ${command}`)
      }
    })

    render(<LiveOrganization />)
    await tick(0)
    expect(discoveryCalls).toBe(1)
    expect(resolveInFlight).not.toBeNull()

    await click(/^Live$/)
    expect(screen.getByRole('button', { name: /Paused/ })).toHaveAttribute(
      'aria-pressed',
      'false',
    )

    await act(async () => {
      resolveInFlight!(emptyDiscovery)
    })
    await tick(0)
    await tick(60_000)

    expect(discoveryCalls).toBe(1)
  })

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
    setupDiscovered(
      vi
        .fn<(id: string) => Promise<RunTopologySnapshot>>()
        .mockResolvedValueOnce(first)
        .mockResolvedValue(next),
    )
    await renderAutoDiscovered()
    const runsList = screen.getByRole('list', { name: 'Observed runs' })
    expect(within(runsList).getAllByRole('button')[0]).toHaveTextContent(
      'active-run',
    )
    expect(topologyCalls()).toEqual([
      ['scope_get_topology', { sourceId: source.source_id, ...key }],
    ])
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
    setupDiscovered(async (runId) =>
      runId === key.run ? old : snapshot(runId, 'succeeded'),
    )
    await renderAutoDiscovered()
    expect(topologyCalls()).toHaveLength(1)
    await click('Refresh topology')
    await tick(4500)
    expect(topologyCalls()).toHaveLength(1)
    const runsList = screen.getByRole('list', { name: 'Observed runs' })
    await act(async () => {
      fireEvent.click(
        within(runsList).getByRole('button', { name: /complete/ }),
      )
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
    setupDiscovered(read)
    await renderAutoDiscovered()
    await tick(1500)
    expect(screen.getByRole('status')).toHaveTextContent(
      'Stale · showing the last observation',
    )
    expect(
      screen.getByRole('button', { name: /Researcher research/ }),
    ).toBeVisible()
    expect(screen.queryByRole('button', { name: /live updates/i })).toBeNull()
    await click('Live')
    await tick(5000)
    expect(read).toHaveBeenCalledTimes(2)
    await click('Refresh topology')
    expect(screen.getByRole('status')).toHaveTextContent('Paused')
    expect(read).toHaveBeenCalledTimes(3)
    const hidden = vi.spyOn(document, 'hidden', 'get').mockReturnValue(true)
    try {
      await click('Paused')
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

  it('validates and opens custom Scope HTTP URLs inside the collapsed Advanced disclosure', async () => {
    setupDiscovered(async () => snapshot(), {
      discovery: { projects: [], runs: [], warnings: [] },
    })
    await renderAutoDiscovered()
    const details = document.querySelector('details')
    expect(details).not.toHaveAttribute('open')
    fireEvent.click(screen.getByText('Advanced connection'))

    const url = screen.getByRole('textbox', { name: 'Numeric loopback URL' })
    expect(url).toHaveValue('http://127.0.0.1:7878')
    fireEvent.change(url, { target: { value: 'http://localhost:7878' } })
    await click('Connect Scope HTTP')
    expect(screen.getByRole('alert')).toHaveTextContent('numeric loopback')

    fireEvent.change(url, { target: { value: 'http://[::1]:7878' } })
    await click('Connect Scope HTTP')
    await tick(0)
    expect(invoke).toHaveBeenCalledWith('scope_open_source', {
      source: { kind: 'scope_http', base_url: 'http://[::1]:7878' },
    })
    expect(invoke).toHaveBeenCalledWith('scope_list_runs', {
      sourceId: source.source_id,
    })
  })

  it('auto-includes connected Workbench runs with redacted topology and supports pagination', async () => {
    const route = { handle: 'fixture-ssh' }
    const binding = {
      route: { kind: 'ssh' },
      service_id: 's-' + 'a'.repeat(64),
    }
    let listPage = 0
    vi.mocked(invoke).mockImplementation(async (command, input) => {
      if (command === 'scope_discover_runs')
        return { projects: [], runs: [], warnings: [] }
      if (command === 'scope_list_projects') return []
      if (command === 'session_routes')
        return {
          selected: route,
          routes: [{ route, label: 'Workbench fixture' }],
        }
      const args = input as {
        request: { command: string; after?: string; run_id?: string }
      }
      if (args.request.command === 'list') {
        listPage += 1
        if (!args.request.after) {
          return {
            runs: [
              {
                run_id: 'logical',
                attempt: 1,
                native_run_id: key.run,
                state: 'running',
                terminal: false,
              },
              {
                run_id: 'second',
                attempt: 1,
                native_run_id: 'second-native',
                state: 'running',
                terminal: false,
              },
            ],
            binding,
            capabilities: { topology: 'run_topology_v1_redacted' },
            next_after: 'page-2',
          }
        }
        return {
          runs: [
            {
              run_id: 'second',
              attempt: 1,
              native_run_id: 'second-native',
              state: 'running',
              terminal: false,
            },
            {
              run_id: 'third',
              attempt: 1,
              native_run_id: 'third-native',
              state: 'running',
              terminal: false,
            },
          ],
          binding,
          capabilities: { topology: 'run_topology_v1_redacted' },
          next_after: null,
        }
      }
      return {
        binding,
        topology: {
          run_id: args.request.run_id ?? 'logical',
          native_run_id:
            args.request.run_id === 'second' ? 'second-native' : key.run,
          attempt: 1,
          topology: {
            ...snapshot(
              args.request.run_id === 'second' ? 'second-native' : key.run,
            ),
            projection: 'workbench',
          },
        },
      }
    })

    await renderAutoDiscovered()
    expect(invoke).toHaveBeenCalledWith('session_request', {
      route,
      binding,
      request: { command: 'topology', run_id: 'logical', attempt: 1 },
    })
    expect(screen.getByText(/Task prose is redacted/)).toBeVisible()

    // Select 'second', then load more pages and verify selection is preserved.
    const runsList = screen.getByRole('list', { name: 'Observed runs' })
    await act(async () => {
      fireEvent.click(within(runsList).getByRole('button', { name: /second/ }))
    })
    await click('Load more runs')
    await tick(0)

    expect(listPage).toBe(2)
    expect(invoke).toHaveBeenCalledWith('session_request', {
      route,
      binding,
      request: { command: 'list', after: 'page-2' },
    })
    expect(within(runsList).getAllByRole('button')).toHaveLength(3)
    expect(
      within(runsList).getByRole('button', { name: /second/ }),
    ).toHaveAttribute('aria-pressed', 'true')
    expect(
      screen.queryByRole('button', { name: 'Load more runs' }),
    ).not.toBeInTheDocument()
  })
})
