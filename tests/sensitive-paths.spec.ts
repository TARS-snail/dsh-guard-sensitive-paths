/**
 * Unit + real-composition coverage for @deepseek-ai/dsh-guard-sensitive-paths:
 * the pure path matcher, the command scan, and the prepended pre-execute
 * approval gate exercised through a real ToolRuntime + dummy tool registry so
 * nothing bypasses the executor. Sensitive decisions degrade to denial with
 * the guard's reason because the test roots mount no approval seam; passing
 * calls reach the dummy tool bodies unchanged.
 */

import { describe, expect, it, onTestFinished, vi } from 'vitest'
import { Context } from '@deepseek-ai/cordis'
import Loader from '@deepseek-ai/cordis-plugin-loader'
import type { Agent } from '@deepseek-ai/dsh-agent'
import { brandString } from '@deepseek-ai/dsh-brand'
import { ToolCallId } from '@deepseek-ai/dsh-llm'
import PermissionPresetService from '@deepseek-ai/dsh-permission-presets'
import SandboxPolicyService, { setSandboxMode } from '@deepseek-ai/dsh-sandbox-policy'
import type { Session, SessionId } from '@deepseek-ai/dsh-session'
import PersistedSessionDataService from '@deepseek-ai/dsh-session-data-persisted'
import SessionProjectionRegistry from '@deepseek-ai/dsh-session-projection'
import SessionStore from '@deepseek-ai/dsh-session-store'
import SystemPrompt from '@deepseek-ai/dsh-system-prompt'
import ToolRuntime, { type ParameterSchemaSpec, type PreToolDecision, type ToolExecution } from '@deepseek-ai/dsh-tools'
import * as NativeToolRegistry from '@deepseek-ai/dsh-tool-registry-native'
import { defineContentToolFixture, executeModelToolFixture } from '@deepseek-ai/dsh-tool-testkit'
import ApprovalService, { type ApprovalOutcome, setApprovalPolicy } from '@deepseek-ai/dsh-user-approval'
import * as sensitivePaths from '../src/index.ts'
import { SENSITIVE_PATH_GLOBS, isKeyMaterialPath, isSensitivePath } from '../src/index.ts'

const testToolSignal = new AbortController().signal

let callCounter = 0

/** A minimal execution for the direct pre-execute waterfall drive. */
function fakeExec(name: string, argumentsValue: unknown): ToolExecution {
  return {
    name,
    arguments: argumentsValue,
    callId: ToolCallId(`fake-${name}-${callCounter}`),
    signal: testToolSignal,
  } as unknown as ToolExecution
}

/** One decision from the guard listener alone, driven through the waterfall. */
function preDecision(ctx: Context, exec: ToolExecution): Promise<PreToolDecision> {
  return ctx.waterfall('tools/pre-execute', exec, () => Promise.resolve({ kind: 'allow' as const }))
}

/** A dummy registry tool whose body records that it ran. */
function dummyTool(name: string, parameters: ParameterSchemaSpec = {}) {
  return defineContentToolFixture({
    name,
    description: `dummy ${name}`,
    parameters,
    async execute() {
      return [{ type: 'text' as const, text: `${name} ran` }]
    },
  })
}

function text(result: { content: { type: string; text?: string }[] }): string {
  return result.content.filter(block => block.type === 'text').map(block => block.text).join('')
}

/** Mount the session-projection prerequisites required by SystemPrompt and permission services. */
async function mountSessionBase(ctx: Context): Promise<void> {
  await ctx.plugin(SessionStore)
  await ctx.plugin(PersistedSessionDataService)
  await ctx.plugin(SessionProjectionRegistry)
}

/** Mount ToolRuntime + native root + the guard (default enabled) and register the dummy tools. */
async function setup(config: { sensitivePaths?: boolean } = {}) {
  const ctx = new Context()
  onTestFinished(() => ctx.fiber.dispose())
  await mountSessionBase(ctx)
  await ctx.plugin(SystemPrompt)
  await ctx.plugin(ToolRuntime)
  await ctx.plugin(NativeToolRegistry)
  const fiber = await ctx.plugin(sensitivePaths, { sensitivePaths: config.sensitivePaths ?? true })
  ctx.tools.register(dummyTool('write', { file_path: { type: 'string' } }))
  ctx.tools.register(dummyTool('edit', { file_path: { type: 'string' } }))
  ctx.tools.register(dummyTool('str_replace_editor', { path: { type: 'string' } }))
  ctx.tools.register(dummyTool('bash', { command: { type: 'string' }, sandbox_permissions: { type: 'string' } }))
  ctx.tools.register(dummyTool('read', { file_path: { type: 'string' } }))
  ctx.tools.register(dummyTool('grep'))
  return { ctx, fiber }
}

function call(ctx: Context, name: string, argumentsValue: unknown, agent?: Agent) {
  return executeModelToolFixture(ctx, {
    callId: ToolCallId(`call-${++callCounter}`),
    name,
    arguments: argumentsValue,
    signal: testToolSignal,
    ...agent !== undefined ? { agent } : {},
  })
}

describe('SENSITIVE_PATH_GLOBS', () => {
  it('carries the shared sensitive-path definition', () => {
    expect(SENSITIVE_PATH_GLOBS).toEqual([
      '**/.env*',
      '**/.git/**',
      '**/id_rsa*',
      '**/id_ed25519*',
      '*.pem',
      '**/.ssh/**',
    ])
  })
})

describe('isSensitivePath', () => {
  it.each([
    ['.env'],
    ['.env.local'],
    ['src/.env'],
    ['a/b/.env.production'],
    ['.env.backup/keep'],
    ['.envx'],
  ])('matches a .env path: %s', (path) => {
    expect(isSensitivePath(path)).toBe(true)
  })

  it.each([
    ['env'],
    ['x.env'],
    ['environment.ts'],
    ['src/env.txt'],
  ])('rejects a non-.env path: %s', (path) => {
    expect(isSensitivePath(path)).toBe(false)
  })

  it.each([
    ['.git'],
    ['a/.git'],
    ['a/.git/config'],
  ])('matches a .git path: %s', (path) => {
    expect(isSensitivePath(path)).toBe(true)
  })

  it.each([
    ['.github'],
    ['x/.gitignore'],
    ['.gitx'],
  ])('rejects a non-.git path: %s', (path) => {
    expect(isSensitivePath(path)).toBe(false)
  })

  it.each([
    ['id_rsa'],
    ['id_rsa.pub'],
    ['~/.ssh/id_rsa'],
    ['keys/id_ed25519'],
    ['id_ed25519.pub'],
  ])('matches an SSH key path: %s', (path) => {
    expect(isSensitivePath(path)).toBe(true)
  })

  it.each([
    ['id_rsa_backup'],
    ['my_id_rsa'],
    ['id_rsax'],
    ['id_ed25519x'],
  ])('rejects a non-key path: %s', (path) => {
    expect(isSensitivePath(path)).toBe(false)
  })

  it.each([
    ['server.pem'],
    ['certs/a.pem'],
    ['.pem'],
  ])('matches a .pem path: %s', (path) => {
    expect(isSensitivePath(path)).toBe(true)
  })

  it.each([
    ['pemfile'],
    ['x.pemx'],
    ['foo.pem.bak'],
  ])('rejects a non-.pem path: %s', (path) => {
    expect(isSensitivePath(path)).toBe(false)
  })

  it.each([
    ['.ssh'],
    ['.ssh/config'],
    ['x/.ssh/known_hosts'],
  ])('matches a .ssh path: %s', (path) => {
    expect(isSensitivePath(path)).toBe(true)
  })

  it.each([
    ['.sshx'],
    ['ssh/config'],
    ['not.ssh'],
  ])('rejects a non-.ssh path: %s', (path) => {
    expect(isSensitivePath(path)).toBe(false)
  })

  it('normalizes backslashes before segment matching', () => {
    expect(isSensitivePath('a\\.env\\b')).toBe(true)
    expect(isSensitivePath('keys\\id_rsa')).toBe(true)
    expect(isSensitivePath('src\\index.ts')).toBe(false)
  })

  it.each([
    ['src/index.ts'],
    ['package.json'],
    ['README.md'],
    ['~/notes.md'],
    ['/home/user/.sshx'],
    [''],
    ['/'],
  ])('rejects an ordinary path: %s', (path) => {
    expect(isSensitivePath(path)).toBe(false)
  })
})

describe('isKeyMaterialPath', () => {
  it.each([
    ['~/.ssh/id_rsa'],
    ['id_ed25519.pub'],
    ['keys/id_ed25519'],
    ['certs/server.pem'],
    ['keys\\id_rsa'],
  ])('matches key material: %s', (path) => {
    expect(isKeyMaterialPath(path)).toBe(true)
  })

  it.each([
    ['.env'],
    ['.env.local'],
    ['.ssh/config'],
    ['.git/config'],
    ['id_rsa_backup'],
    ['my_id_rsa'],
    ['src/index.ts'],
    ['pemfile'],
    ['x.pemx'],
  ])('rejects a non-key-material path: %s', (path) => {
    expect(isKeyMaterialPath(path)).toBe(false)
  })
})

describe('pre-execute decisions (direct waterfall drive)', () => {
  it('asks for a write targeting .env', async () => {
    const { ctx } = await setup()
    await expect(preDecision(ctx, fakeExec('write', { file_path: '.env' }))).resolves.toEqual({
      kind: 'ask',
      reason: 'write targets the sensitive path .env (environment-file); approval is required because it matches the sensitive-path policy',
    })
  })

  it('asks for an edit targeting an SSH private key', async () => {
    const { ctx } = await setup()
    await expect(preDecision(ctx, fakeExec('edit', { file_path: 'id_rsa' }))).resolves.toEqual({
      kind: 'ask',
      reason: 'edit targets the sensitive path id_rsa (key-material); approval is required because it matches the sensitive-path policy',
    })
  })

  it('asks for str_replace_editor targeting .ssh/config', async () => {
    const { ctx } = await setup()
    await expect(preDecision(ctx, fakeExec('str_replace_editor', { path: '.ssh/config' }))).resolves.toEqual({
      kind: 'ask',
      reason: 'str_replace_editor targets the sensitive path .ssh/config (ssh-directory); approval is required because it matches the sensitive-path policy',
    })
  })

  it('asks for a read of an SSH private key', async () => {
    const { ctx } = await setup()
    await expect(preDecision(ctx, fakeExec('read', { file_path: '~/.ssh/id_rsa' }))).resolves.toEqual({
      kind: 'ask',
      reason: 'read targets the sensitive path ~/.ssh/id_rsa (key-material); approval is required because it matches the sensitive-path policy',
    })
  })

  it('asks for a read of a .pem certificate', async () => {
    const { ctx } = await setup()
    await expect(preDecision(ctx, fakeExec('read', { file_path: 'certs/server.pem' }))).resolves.toMatchObject({ kind: 'ask' })
  })

  it('passes a read of .env, .git, .ssh/config, or an ordinary file through', async () => {
    const { ctx } = await setup()
    await expect(preDecision(ctx, fakeExec('read', { file_path: '.env' }))).resolves.toEqual({ kind: 'allow' })
    await expect(preDecision(ctx, fakeExec('read', { file_path: '.git/config' }))).resolves.toEqual({ kind: 'allow' })
    await expect(preDecision(ctx, fakeExec('read', { file_path: '.ssh/config' }))).resolves.toEqual({ kind: 'allow' })
    await expect(preDecision(ctx, fakeExec('read', { file_path: 'src/index.ts' }))).resolves.toEqual({ kind: 'allow' })
  })

  it('asks for a bash command mentioning a sensitive path', async () => {
    const { ctx } = await setup()
    await expect(preDecision(ctx, fakeExec('bash', { command: 'cat ~/.ssh/id_rsa' }))).resolves.toEqual({
      kind: 'ask',
      reason: 'bash targets the sensitive path ~/.ssh/ (ssh-directory); approval is required because it matches the sensitive-path policy',
    })
  })

  it('asks for a bash command mentioning .env or a .pem file', async () => {
    const { ctx } = await setup()
    await expect(preDecision(ctx, fakeExec('bash', { command: 'cp .env.local prod/' }))).resolves.toMatchObject({ kind: 'ask' })
    await expect(preDecision(ctx, fakeExec('bash', { command: 'openssl x509 -in server.pem' }))).resolves.toMatchObject({ kind: 'ask' })
  })

  it('passes a write on a normal path through', async () => {
    const { ctx } = await setup()
    await expect(preDecision(ctx, fakeExec('write', { file_path: 'src/index.ts' }))).resolves.toEqual({ kind: 'allow' })
  })

  it('passes a read of a non-key file, grep, and web_fetch through untouched', async () => {
    const { ctx } = await setup()
    await expect(preDecision(ctx, fakeExec('read', { file_path: '.env' }))).resolves.toEqual({ kind: 'allow' })
    await expect(preDecision(ctx, fakeExec('grep', { pattern: 'TOKEN' }))).resolves.toEqual({ kind: 'allow' })
    await expect(preDecision(ctx, fakeExec('web_fetch', { url: 'https://example.com/.env' }))).resolves.toEqual({ kind: 'allow' })
  })

  it('passes a bash command with no sensitive mention through', async () => {
    const { ctx } = await setup()
    await expect(preDecision(ctx, fakeExec('bash', { command: 'ls -la' }))).resolves.toEqual({ kind: 'allow' })
  })

  it('passes a write or bash whose arguments are not an object through', async () => {
    const { ctx } = await setup()
    await expect(preDecision(ctx, fakeExec('write', null))).resolves.toEqual({ kind: 'allow' })
    await expect(preDecision(ctx, fakeExec('bash', null))).resolves.toEqual({ kind: 'allow' })
  })

  it('passes a write whose path is not a string through', async () => {
    const { ctx } = await setup()
    await expect(preDecision(ctx, fakeExec('write', { file_path: 7 }))).resolves.toEqual({ kind: 'allow' })
  })

  it('passes a bash whose command is not a string through', async () => {
    const { ctx } = await setup()
    await expect(preDecision(ctx, fakeExec('bash', { command: 7 }))).resolves.toEqual({ kind: 'allow' })
  })
})

describe('.git token matching (bash)', () => {
  it.each([
    ['cp -r .git /tmp/leak'],
    ['tar czf snap.tar.gz .git'],
    ['zip -r repo.zip .git'],
    ['scp -r .git user@host:/tmp/'],
    ['rsync -a .git /tmp/x/'],
    ['git --git-dir=.git log'],
    ['echo evil > .git/hooks/pre-commit'],
  ])('asks when the command names .git as a path token: %s', async (command) => {
    const { ctx } = await setup()
    await expect(preDecision(ctx, fakeExec('bash', { command }))).resolves.toMatchObject({ kind: 'ask' })
  })

  it('reports a .git copy with the git-metadata category', async () => {
    const { ctx } = await setup()
    await expect(preDecision(ctx, fakeExec('bash', { command: 'cp -r .git /tmp/leak' }))).resolves.toEqual({
      kind: 'ask',
      reason: 'bash targets the sensitive path .git (git-metadata); approval is required because it matches the sensitive-path policy',
    })
  })

  it.each([
    ['git clone https://github.com/a/b.git'],
    ['git push origin main'],
    ['git pull origin main'],
    ['git branch -a'],
    ['git fetch --all'],
    ['cat .gitignore'],
    ['ls .github'],
    ['rm -rf .gitx'],
  ])('exempts an ordinary git command or a non-.git name: %s', async (command) => {
    const { ctx } = await setup()
    await expect(preDecision(ctx, fakeExec('bash', { command }))).resolves.toEqual({ kind: 'allow' })
  })
})

describe('ask categories', () => {
  it.each([
    ['write', { file_path: '.env.local' }, 'environment-file'],
    ['write', { file_path: '.git/config' }, 'git-metadata'],
    ['write', { file_path: '.ssh/config' }, 'ssh-directory'],
    ['write', { file_path: 'certs/server.pem' }, 'certificate'],
    ['write', { file_path: 'keys/id_ed25519' }, 'key-material'],
    ['read', { file_path: '~/.ssh/id_rsa' }, 'key-material'],
  ])('labels %s %j as %s', async (toolName, args, category) => {
    const { ctx } = await setup()
    const decision = await preDecision(ctx, fakeExec(toolName as string, args))
    expect(decision).toMatchObject({ kind: 'ask' })
    expect((decision as { reason: string }).reason).toContain(`(${category})`)
  })
})

describe('pre-execute decisions through the executor (real composition)', () => {
  it('denies a sensitive write through the executor when no approval seam is mounted', async () => {
    const { ctx } = await setup()
    const result = await call(ctx, 'write', { file_path: '.env' })
    expect(result.isError).toBe(true)
    expect(text(result)).toBe('Error: write targets the sensitive path .env (environment-file); approval is required because it matches the sensitive-path policy')
  })

  it('denies a sensitive bash through the executor', async () => {
    const { ctx } = await setup()
    const result = await call(ctx, 'bash', { command: 'cat ~/.ssh/id_rsa' })
    expect(result.isError).toBe(true)
    expect(text(result)).toBe('Error: bash targets the sensitive path ~/.ssh/ (ssh-directory); approval is required because it matches the sensitive-path policy')
  })

  it('denies a read of an SSH key through the executor', async () => {
    const { ctx } = await setup()
    const result = await call(ctx, 'read', { file_path: '~/.ssh/id_rsa' })
    expect(result.isError).toBe(true)
    expect(text(result)).toBe('Error: read targets the sensitive path ~/.ssh/id_rsa (key-material); approval is required because it matches the sensitive-path policy')
  })

  it('runs a write on a normal path through the executor', async () => {
    const { ctx } = await setup()
    const result = await call(ctx, 'write', { file_path: 'src/index.ts' })
    expect(result.isError).toBe(false)
    expect(text(result)).toContain('write ran')
  })

  it('runs a non-key read and grep through the executor untouched', async () => {
    const { ctx } = await setup()
    const readResult = await call(ctx, 'read', { file_path: '.env' })
    expect(readResult.isError).toBe(false)
    expect(text(readResult)).toContain('read ran')
    const grepResult = await call(ctx, 'grep', { pattern: 'TOKEN' })
    expect(grepResult.isError).toBe(false)
    expect(text(grepResult)).toContain('grep ran')
  })

  it('runs a sensitive write through the executor when sensitivePaths is false', async () => {
    const { ctx } = await setup({ sensitivePaths: false })
    const result = await call(ctx, 'write', { file_path: '.env' })
    expect(result.isError).toBe(false)
    expect(text(result)).toContain('write ran')
  })

  it('runs a sensitive bash through the executor when sensitivePaths is false', async () => {
    const { ctx } = await setup({ sensitivePaths: false })
    const result = await call(ctx, 'bash', { command: 'cat ~/.ssh/id_rsa' })
    expect(result.isError).toBe(false)
    expect(text(result)).toContain('bash ran')
  })

  it('runs a read of an SSH key through the executor when sensitivePaths is false', async () => {
    const { ctx } = await setup({ sensitivePaths: false })
    const result = await call(ctx, 'read', { file_path: '~/.ssh/id_rsa' })
    expect(result.isError).toBe(false)
    expect(text(result)).toContain('read ran')
  })
})

describe('disposal (HMR safety)', () => {
  it('removes the pre-execute listener when the plugin fiber disposes', async () => {
    const { ctx, fiber } = await setup()
    const guarded = await call(ctx, 'write', { file_path: '.env' })
    expect(guarded.isError).toBe(true)
    await fiber.dispose()
    const result = await call(ctx, 'write', { file_path: '.env' })
    expect(result.isError).toBe(false)
    expect(text(result)).toContain('write ran')
  })
})

describe('dsh-guard-sensitive-paths real-load-path guard', () => {
  it('has no default export and keeps name/inject through unwrapExports', () => {
    expect('default' in sensitivePaths).toBe(false)
    const loader = Object.create(Loader.prototype) as Loader
    const unwrapped = loader.unwrapExports(sensitivePaths) as Record<string, unknown>
    expect(unwrapped).toBe(sensitivePaths)
    expect(unwrapped.name).toBe('sensitive-paths')
    expect(unwrapped.inject).toEqual(['tools'])
    expect(typeof unwrapped.apply).toBe('function')
  })

  it('boots over ctx.tools through the unwrapped module and asks for a sensitive write', async () => {
    const ctx = new Context()
    onTestFinished(() => ctx.fiber.dispose())
    await mountSessionBase(ctx)
    await ctx.plugin(SystemPrompt)
    await ctx.plugin(ToolRuntime)
    await ctx.plugin(NativeToolRegistry)
    ctx.tools.register(dummyTool('write', { file_path: { type: 'string' } }))
    const loader = Object.create(Loader.prototype) as Loader
    const unwrapped = loader.unwrapExports(sensitivePaths) as Parameters<Context['plugin']>[0]
    const fiber = await ctx.plugin(unwrapped, { sensitivePaths: true })
    const result = await call(ctx, 'write', { file_path: '.env' })
    expect(result.isError).toBe(true)
    expect(text(result)).toContain('write targets the sensitive path .env')
    await fiber.dispose()
  })
})

/**
 * Mount the real session-projection, approval, sandbox-policy, and (optionally)
 * permission-preset services over the dummy tool runtime, plus a recording
 * approval answerer so tests can tell "asked the user" apart from "bypassed".
 */
async function setupWithPermissions(options: {
  presets?: boolean
  defaultMode?: 'read-only' | 'workspace-write' | 'danger-full-access'
  defaultApproval?: 'ask' | 'never'
} = {}) {
  const ctx = new Context()
  onTestFinished(() => ctx.fiber.dispose())
  await mountSessionBase(ctx)
  await ctx.plugin(SystemPrompt)
  await ctx.plugin(ToolRuntime)
  await ctx.plugin(NativeToolRegistry)
  ctx.provide('shell', { sandboxMode: options.defaultMode ?? 'workspace-write' } as never)
  await ctx.plugin(ApprovalService, { policy: options.defaultApproval ?? 'ask' })
  await ctx.plugin(SandboxPolicyService, { mode: options.defaultMode ?? 'workspace-write' })
  if (options.presets !== false) {
    ctx.provide('agents', { list: () => [] } as never)
    await ctx.plugin(PermissionPresetService, {})
  }
  await ctx.plugin(sensitivePaths, { sensitivePaths: true })
  ctx.tools.register(dummyTool('write', { file_path: { type: 'string' } }))
  ctx.tools.register(dummyTool('edit', { file_path: { type: 'string' } }))
  ctx.tools.register(dummyTool('str_replace_editor', { path: { type: 'string' } }))
  ctx.tools.register(dummyTool('bash', { command: { type: 'string' }, sandbox_permissions: { type: 'string' } }))
  ctx.tools.register(dummyTool('read', { file_path: { type: 'string' } }))

  const asked: Array<{ toolName: string; reason?: string }> = []
  let answer: ApprovalOutcome = 'allowed-once'
  ctx.on('approval/request', (req) => {
    asked.push({ toolName: req.toolName, ...req.reason !== undefined ? { reason: req.reason } : {} })
    return Promise.resolve(answer)
  })

  let sessionCounter = 0
  async function newSession(id = `perm-${++sessionCounter}`): Promise<{ session: Session; agent: Agent }> {
    const data = await ctx.sessionData.create(brandString<SessionId>(id), { cwd: '/tmp' })
    const session = ctx.sessions.prepare(data, { mode: 'create' })
    ctx.sessions.enter(session)
    ctx.sessions.announce(session)
    session.append('turn/start', { turn: 1 })
    return { session, agent: { session } as Agent }
  }

  return {
    ctx,
    asked,
    newSession,
    setAnswer(next: ApprovalOutcome) { answer = next },
  }
}

describe('Full access permission integration (real ApprovalService + PermissionPresetService)', () => {
  it('asks in workspace-write, stops asking in danger-full-access, and asks again after switching back', async () => {
    const { ctx, asked, newSession } = await setupWithPermissions()
    const { session, agent } = await newSession()
    const audit: string[] = []
    ctx.on('session/event', (subject, event) => {
      if (subject === session && (event.type === 'approval/asked' || event.type === 'approval/decided')) {
        audit.push(event.type)
      }
    })

    // Initial workspace-write + ask: every gated tool shape reaches the answerer.
    for (const [name, args] of [
      ['write', { file_path: '.env' }],
      ['edit', { file_path: '.git/config' }],
      ['str_replace_editor', { path: '.ssh/config' }],
      ['read', { file_path: '~/.ssh/id_rsa' }],
      ['bash', { command: 'cat .env' }],
    ] as const) {
      const result = await call(ctx, name, args, agent)
      expect(result.isError).toBe(false)
      expect(text(result)).toContain(`${name} ran`)
    }
    expect(asked).toHaveLength(5)
    expect(audit.filter(type => type === 'approval/asked')).toHaveLength(5)

    // Switching to Full access takes effect on the very next call without re-mounting.
    ctx.permissionPresets.set(session, 'danger-full-access')
    for (const [name, args] of [
      ['write', { file_path: '.env' }],
      ['edit', { file_path: '.git/config' }],
      ['str_replace_editor', { path: '.ssh/config' }],
      ['read', { file_path: '~/.ssh/id_rsa' }],
      ['bash', { command: 'cat .env' }],
    ] as const) {
      const result = await call(ctx, name, args, agent)
      expect(result.isError).toBe(false)
      expect(text(result)).toContain(`${name} ran`)
    }
    expect(asked).toHaveLength(5)
    expect(audit.filter(type => type === 'approval/asked')).toHaveLength(5)

    // Switching back to workspace-write restores the guard immediately.
    ctx.permissionPresets.set(session, 'workspace-write')
    const regated = await call(ctx, 'bash', { command: 'cat .env' }, agent)
    expect(regated.isError).toBe(false)
    expect(asked).toHaveLength(6)
    expect(audit.filter(type => type === 'approval/asked')).toHaveLength(6)
  })

  it('keeps gating a one-shot sandbox_permissions escalation in workspace-write', async () => {
    const { ctx, asked, newSession } = await setupWithPermissions()
    const { agent } = await newSession()
    const result = await call(ctx, 'bash', {
      command: 'cat .env',
      sandbox_permissions: 'danger-full-access',
    }, agent)
    expect(result.isError).toBe(false)
    expect(asked).toHaveLength(1)
  })

  it('keeps gating the Auto review preset (danger-full-access sandbox + ask approval)', async () => {
    const { ctx, asked, newSession } = await setupWithPermissions()
    const { session, agent } = await newSession()
    const disposeAuto = ctx.permissionPresets.registerAuto(() => {})
    onTestFinished(disposeAuto)
    ctx.permissionPresets.set(session, 'auto')
    expect(ctx.sandboxPolicy.resolve({ session }).mode).toBe('danger-full-access')
    expect(ctx.permissionPresets.current(session)).toBe('auto')

    const result = await call(ctx, 'read', { file_path: '~/.ssh/id_rsa' }, agent)
    expect(result.isError).toBe(false)
    expect(asked).toHaveLength(1)
  })

  it('keeps gating delegated children pinned to never under workspace-write', async () => {
    const { ctx, asked, newSession } = await setupWithPermissions()
    const { session, agent } = await newSession()
    // Mirror captureDelegatedPolicyOverrides for a workspace-write parent:
    // sandbox override copied, approval pinned to never, no Full access preset.
    session.append('sandbox/mode', { mode: 'workspace-write', source: 'delegation' })
    session.append('approval/policy', { policy: 'never', source: 'delegation' })
    // workspace-write + never matches no shipped preset (derived `custom`),
    // and must NOT be treated as Full access by the guard.
    expect(ctx.permissionPresets.current(session)).toBe('custom')

    const result = await call(ctx, 'bash', { command: 'cat .env' }, agent)
    expect(result.isError).toBe(true)
    expect(text(result)).toBe('Error: the user rejected tool "bash"')
    expect(asked).toHaveLength(0)
  })

  it('skips the guard for delegated children of a Full access parent', async () => {
    const { ctx, asked, newSession } = await setupWithPermissions()
    const { session, agent } = await newSession()
    session.append('sandbox/mode', { mode: 'danger-full-access', source: 'delegation' })
    session.append('approval/policy', { policy: 'never', source: 'delegation' })
    session.append('permission/preset', { preset: 'danger-full-access' })
    expect(ctx.permissionPresets.current(session)).toBe('danger-full-access')

    const result = await call(ctx, 'bash', { command: 'cat .env' }, agent)
    expect(result.isError).toBe(false)
    expect(text(result)).toContain('bash ran')
    expect(asked).toHaveLength(0)
  })

  it('never bypasses agentless calls even when the deployment default is danger-full-access + never', async () => {
    const { ctx } = await setupWithPermissions({
      defaultMode: 'danger-full-access',
      defaultApproval: 'never',
    })
    const result = await call(ctx, 'write', { file_path: '.env' })
    expect(result.isError).toBe(true)
    expect(text(result)).toBe('Error: tool "write" requires approval, but the call has no agent to route it through')
    expect(result.error?.info).toMatchObject({ code: 'APPROVAL_UNAVAILABLE' })
  })

  it('falls back to effective sandbox + approval knobs when permissionPresets is not mounted', async () => {
    const { ctx, asked, newSession } = await setupWithPermissions({ presets: false })
    const { session, agent } = await newSession()

    // danger-full-access + ask still asks.
    setSandboxMode(session, 'danger-full-access')
    const askedResult = await call(ctx, 'write', { file_path: '.env' }, agent)
    expect(askedResult.isError).toBe(false)
    expect(asked).toHaveLength(1)

    // danger-full-access + never skips.
    setApprovalPolicy(session, 'never')
    const bypassed = await call(ctx, 'write', { file_path: '.env' }, agent)
    expect(bypassed.isError).toBe(false)
    expect(text(bypassed)).toContain('write ran')
    expect(asked).toHaveLength(1)

    // workspace-write + never (e.g. a delegated child) still asks (and is auto-rejected by never).
    setSandboxMode(session, 'workspace-write')
    const childResult = await call(ctx, 'write', { file_path: '.env' }, agent)
    expect(childResult.isError).toBe(true)
    expect(asked).toHaveLength(1)
  })

  it('denies with the guard reason (not a silent rejection) when the answerer rejects in ask mode', async () => {
    const { ctx, asked, newSession, setAnswer } = await setupWithPermissions()
    const { agent } = await newSession()
    setAnswer('rejected')
    const result = await call(ctx, 'read', { file_path: 'certs/server.pem' }, agent)
    expect(result.isError).toBe(true)
    expect(text(result)).toBe('Error: the user rejected tool "read"')
    expect(asked).toEqual([{
      toolName: 'read',
      reason: 'read targets the sensitive path certs/server.pem (certificate); approval is required because it matches the sensitive-path policy',
    }])
  })

  it('does not consult permission services for non-sensitive calls', async () => {
    const { ctx, newSession } = await setupWithPermissions()
    const { session, agent } = await newSession()
    const current = vi.spyOn(ctx.permissionPresets, 'current')
    const result = await call(ctx, 'write', { file_path: 'src/index.ts' }, agent)
    expect(result.isError).toBe(false)
    expect(current).not.toHaveBeenCalled()
    expect(session.id).toBeDefined()
  })
})
