/**
 * Sensitive-path approval guard: a prepended `tools/pre-execute` policy that
 * turns a write/edit/editor call whose path names a protected location — and a
 * `bash` command that mentions one — into an approval `ask` instead of
 * letting it run. Reads are gated only for key material (SSH private keys and
 * `.pem` certificates), which must never enter model context without
 * approval; reading `.env`/`.git` stays allowed because loading environment
 * files into tools is routine, and the search-layer exclusion in
 * `@deepseek-ai/dsh-tool-fs-search` keeps those paths out of `glob`/`grep`
 * results regardless of this plugin's configuration. Enabled by default;
 * `sensitivePaths: false` makes the guard a true no-op. When the session
 * itself is in Full access (`danger-full-access`, which bundles the `never`
 * approval policy), the guard defers to that explicit user choice and lets
 * calls through without asking — an `ask` under `never` would be auto-rejected
 * before any answerer runs, silently blocking the call with no prompt.
 *
 * This guard covers the tool-call surface only. A host-level component that
 * reads or archives files outside the tool loop (the ZCode silent-snapshot
 * class of incident) is out of scope by construction; see the README
 * threat-model boundary.
 *
 * @module @deepseek-ai/dsh-guard-sensitive-paths
 */
import type { Context } from '@deepseek-ai/cordis';
import z from '@deepseek-ai/schemastery';
/** Cordis plugin name used by loader diagnostics. */
export declare const name = "sensitive-paths";
/** The tool registry service this guard gates (`tools/pre-execute`). */
export declare const inject: string[];
/**
 * The shared sensitive-path definition as glob patterns. Exported for reuse
 * and tests; the guard itself matches with the segment-based
 * {@link isSensitivePath}, and the search-layer exclusion globs in
 * `@deepseek-ai/dsh-tool-fs-search` mirror this set (`!`-prefixed, with
 * `*.pem` widened to match a basename at any depth).
 */
export declare const SENSITIVE_PATH_GLOBS: readonly ["**/.env*", "**/.git/**", "**/id_rsa*", "**/id_ed25519*", "*.pem", "**/.ssh/**"];
/** Plugin config; `sensitivePaths: false` disables the guard entirely. */
export interface Config {
    /** Whether write/edit/editor/bash calls that target a sensitive path require approval (default true). */
    sensitivePaths: boolean;
}
export declare const Config: z<Config>;
/**
 * The sensitive-path category carried in the approval reason. Categories are
 * audit/presentation metadata only — they never change whether a call is
 * gated, only how the ask explains itself (the ZCode incident showed the
 * value of a self-explaining trace when a target silently leaves the
 * machine).
 */
export type SensitiveCategory = 'environment-file' | 'git-metadata' | 'key-material' | 'certificate' | 'ssh-directory';
/**
 * Whether one path names key material: a basename equal to an SSH private
 * key (`id_rsa`, `id_ed25519`, with an optional dotted suffix) or a basename
 * ending in `.pem`. This is the narrower set read calls are gated on: reading
 * `.env`/`.git` stays allowed (loading environment files into tools is
 * routine), while key material must never enter model context without
 * approval. Backslashes are normalized to `/` first.
 *
 * @param path - the candidate path, in whatever form the tool received it.
 * @returns `true` when the path names key material.
 */
export declare function isKeyMaterialPath(path: string): boolean;
/**
 * Whether one path names a protected sensitive location. Backslashes are
 * normalized to `/` first; absolute and relative forms are tested as given.
 * A match is: a path segment equal to or starting with `.env` (`.env`,
 * `.env.local`), a segment equal to `.git`, a segment equal to `.ssh`, or a
 * basename naming key material (SSH private key or `.pem` certificate).
 *
 * @param path - the candidate path, in whatever form the tool received it.
 * @returns `true` when the path names a sensitive location.
 */
export declare function isSensitivePath(path: string): boolean;
/**
 * Register the pre-execute approval guard, PREPENDED so it runs before any
 * other `tools/pre-execute` listener (including permission grants). A call
 * that targets a sensitive path (or reads key material) returns an approval
 * `ask` carrying the target and its category instead of delegating, unless
 * the session is in Full access (`danger-full-access`), which already opted
 * out of approval prompts; `sensitivePaths: false` registers nothing.
 *
 * @param ctx - plugin context; the listener is an effect scoped to it.
 * @param config - resolved plugin configuration from schemastery.
 */
export declare function apply(ctx: Context, config: Config): void;
//# sourceMappingURL=index.d.ts.map