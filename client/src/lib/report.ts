import { EXPOSURE_TEXT, SSVC_TEXT } from './exposure'
import type { Finding, ScanResult, Tier, UpgradePlan } from '../types'
import { computeFunnel } from './funnel'
import { formatEpss, safeHttpUrl, depPath } from './format'
import { effectiveTier, findingKey, isLowered, type ReviewState } from './review'
import { SEVERITY_LABEL, TIER_BLURB, TIER_LABEL, TIER_ORDER } from './tiers'

/** Untrusted advisory text goes into Markdown: flatten to one line and neutralise markup. */
function md(text: string): string {
  return text
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/[\\`*_{}[\]<>|#]/g, (c) => `\\${c}`)
}

function code(text: string): string {
  const flat = text.replace(/\s+/g, ' ').trim()
  const fence = flat.includes('`') ? '``' : '`'
  return `${fence}${flat}${fence}`
}

function fenced(text: string, lang = ''): string {
  let fence = '```'
  while (text.includes(fence)) fence += '`'
  return `${fence}${lang}\n${text}\n${fence}`
}

export function reviewExport(result: ScanResult, review: ReviewState) {
  return result.findings.map((f) => {
    const r = review[findingKey(f)]
    return {
      key: findingKey(f),
      originalTier: f.tier,
      effectiveTier: effectiveTier(f, r),
      loweredByReviewer: isLowered(f, r),
      aiDecision: r?.ai ?? null,
    }
  })
}

export function buildJson(result: ScanResult, review: ReviewState): string {
  return JSON.stringify({ ...result, review: reviewExport(result, review) }, null, 2)
}

// ---------- shared by the Markdown and PDF reports ----------

/** The scorer also lists severity, EPSS, prod/dev, direct/transitive and the chain; reports show those in their own
 *  columns, so these are the reasons that actually decided the priority (KEV, exposure, AI code check, malicious). */
const ROUTINE_REASON = /^(EPSS\b|Severity:|Dev-only|Production dependency|Direct dependency|Transitive dependency|Via )/
export function decidingReasons(f: Finding): string[] {
  return f.reasons.filter((s) => !ROUTINE_REASON.test(s)).map((s) => s.replace(/`/g, ''))
}

/**
 * Plain-language "why this priority": first the tier rule that applied (mirrors tierFor/applyExposure in
 * server/src/pipeline/score.ts, read back from the scored tier), then the supporting facts (exposure, AI check).
 */
export function priorityExplanation(f: Finding, r?: ReviewState[string]): string[] {
  const sev = SEVERITY_LABEL[f.advisory.severity]
  const epss = `EPSS ${formatEpss(f.enrichment.epss)}`
  const malicious = f.advisory.id.startsWith('MAL-') || f.advisory.aliases.some((a) => a.startsWith('MAL-'))
  const base = f.exposure?.lowered ? TIER_ORDER[TIER_ORDER.indexOf(f.tier) - 1]! : f.tier
  let rule: string
  if (malicious) rule = 'Known malicious package: remove it.'
  else if (f.enrichment.kev === true) rule = 'On the CISA KEV list: already exploited in real attacks. KEV findings are always Fix now and are never lowered.'
  else if (base === 'FIX_NOW')
    rule =
      f.ai?.verdict === 'USES_VULNERABLE_API'
        ? `${sev} severity in production code, and your code calls the vulnerable function.`
        : `${sev} severity in production code with a high chance of exploitation (${epss}).`
  else if (base === 'FIX_SPRINT')
    rule =
      f.advisory.severity === 'HIGH' || f.advisory.severity === 'CRITICAL'
        ? `${sev} severity in production code; exploitation is less likely (${epss}), so not an emergency.`
        : `${sev} severity, but a high chance of exploitation (${epss}).`
  else if (base === 'PLAN') rule = `${sev} severity in production code with a low chance of exploitation (${epss}).`
  else rule = 'Development-only package: it does not ship to production.'

  const out = [rule]
  if (f.exposure?.lowered) out.push(`Moved down one step to ${TIER_LABEL[f.tier]}: ${EXPOSURE_TEXT[f.exposure.level].en.toLowerCase()}.`)
  for (const s of decidingReasons(f)) if (!/^(On CISA KEV|Known malicious)/.test(s) && !/: lowered one step$/.test(s)) out.push(s)
  if (r && isLowered(f, r)) out.push(`Lowered by a reviewer from ${TIER_LABEL[f.tier]} to ${TIER_LABEL[effectiveTier(f, r)]}.`)
  return out
}

export function reportDate(iso: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  const date = d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' })
  const time = d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit', timeZone: 'UTC' })
  return `${date}, ${time} UTC`
}

export interface ActionItem {
  plan: UpgradePlan
  findings: Finding[]
  tier: Tier // most urgent tier among the findings this upgrade fixes
}

/** One row per upgrade, most urgent first: one upgrade often fixes several advisories. */
export function actionPlan(result: ScanResult, review: ReviewState): ActionItem[] {
  const items = result.plans.map((plan) => {
    const findings = result.findings.filter((f) => f.pkg.name === plan.name && f.pkg.version === plan.from)
    const tiers = findings.map((f) => effectiveTier(f, review[findingKey(f)]))
    const tier = TIER_ORDER.find((t) => tiers.includes(t)) ?? 'MONITOR'
    return { plan, findings, tier }
  })
  const rank = (t: Tier) => TIER_ORDER.indexOf(t)
  return items.sort((a, b) => rank(a.tier) - rank(b.tier) || b.findings.length - a.findings.length || a.plan.name.localeCompare(b.plan.name))
}

// ---------- Markdown report ----------

const TIER_EMOJI: Record<Tier, string> = { FIX_NOW: '🔴', FIX_SPRINT: '🟠', PLAN: '🔵', MONITOR: '⚪' }
const TIER_WHEN: Record<Tier, string> = { FIX_NOW: 'Today', FIX_SPRINT: 'This week or sprint', PLAN: 'Add to the backlog', MONITOR: 'Keep an eye on it' }
const DETAIL_TIERS: Tier[] = ['FIX_NOW', 'FIX_SPRINT'] // full write-ups; Plan and Monitor get one table row each
const MAX_REFS = 3

const cell = (text: string) => md(text) || '—'
const tierName = (t: Tier) => `${TIER_EMOJI[t]} ${TIER_LABEL[t]}`
const anchor = (title: string) => '#' + title.toLowerCase().replace(/[^\p{L}\p{N} -]/gu, '').trim().replace(/ /g, '-')

function advisoryLink(f: Finding): string {
  return `[${md(f.advisory.id)}](https://osv.dev/vulnerability/${encodeURIComponent(f.advisory.id)})`
}
function kevText(f: Finding): string {
  return f.enrichment.kev === true ? '**Yes, exploited in the wild**' : f.enrichment.kev === false ? 'No' : 'No CVE to check'
}
function fixText(plan: UpgradePlan | undefined): string {
  if (!plan?.to) return 'No verified fix yet'
  return `${code(plan.from)} → ${code(plan.to)}${plan.jump ? ` (${plan.jump})` : ''}${plan.viaParent ? ` via ${code(plan.viaParent)}` : ''}`
}
const planFor = (result: ScanResult, f: Finding) => result.plans.find((p) => p.name === f.pkg.name && p.from === f.pkg.version)

function findingDetails(n: number, f: Finding, review: ReviewState, result: ScanResult): string[] {
  const r = review[findingKey(f)]
  const out: string[] = []
  out.push(`#### ${n}. ${md(f.pkg.name)} ${md(f.pkg.version)}: ${md(f.advisory.summary) || md(f.advisory.id)}`)
  out.push('')
  out.push('| | |')
  out.push('|---|---|')
  out.push(`| **Advisory** | ${[advisoryLink(f), ...f.advisory.aliases.map(code)].join(' · ')} |`)
  out.push(`| **Severity** | ${SEVERITY_LABEL[f.advisory.severity]} |`)
  out.push(`| **Exploit likelihood** | EPSS ${formatEpss(f.enrichment.epss)} (chance of exploitation in the next 30 days) |`)
  out.push(`| **On CISA KEV** | ${kevText(f)} |`)
  out.push(`| **Dependency** | ${f.pkg.dev ? 'Development only' : 'Production'} · ${f.pkg.direct ? 'direct' : 'transitive'} · ${depPath(f.pkg.path, f.pkg.name).map(code).join(' → ')} |`)
  if (f.exposure) out.push(`| **Exposure** | ${EXPOSURE_TEXT[f.exposure.level].en}${f.exposure.lowered ? ' (lowered one step)' : ''} · ${SSVC_TEXT[f.exposure.ssvc]} |`)
  if (f.ai) out.push(`| **AI code check** | ${AI_TEXT[f.ai.verdict]}${r?.ai ? ` (reviewer ${r.ai} this)` : ' (awaiting human review)'} |`)
  out.push(`| **Fix** | ${fixText(planFor(result, f))} |`)
  out.push('')
  const why = priorityExplanation(f, r)
  {
    out.push('**Why this priority**')
    out.push('')
    for (const w of why) out.push(`- ${md(w)}`)
    out.push('')
  }
  const evidence = [
    ...(f.exposure?.evidence ?? []).map((e) => ({ where: `${e.file}:${e.line}`, quote: e.quote })),
    ...(f.ai?.citations ?? []).map((c) => ({ where: `${c.file}:${c.line}`, quote: c.quote })),
  ]
  if (f.exposure?.reason || evidence.length || f.ai?.reasoning) {
    out.push('**Evidence**')
    out.push('')
    if (f.exposure?.reason) out.push(`- ${md(f.exposure.reason)}`)
    if (f.ai?.reasoning) out.push(`- AI: ${md(f.ai.reasoning)}`)
    for (const e of evidence) out.push(`- ${code(e.where)}${e.quote?.trim() ? ` ${code(e.quote)}` : ''}`)
    out.push('')
  }
  const refs = f.advisory.references.map(safeHttpUrl).filter((u): u is string => u !== null)
  if (refs.length) {
    const more = refs.length > MAX_REFS ? ` and ${refs.length - MAX_REFS} more on the advisory page` : ''
    out.push(`**References:** ${refs.slice(0, MAX_REFS).map((u, i) => `[${i + 1}](${u})`).join(' · ')}${more}`)
    out.push('')
  }
  return out
}

const AI_TEXT: Record<NonNullable<Finding['ai']>['verdict'], string> = {
  USES_VULNERABLE_API: '**Your code calls the vulnerable function**',
  NO_VULNERABLE_USAGE_FOUND: 'No vulnerable usage found (needs review, not proof of safety)',
  UNCERTAIN: 'Uncertain',
}

export function buildMarkdown(result: ScanResult, review: ReviewState, source: 'api' | 'mock', projectName = 'Project'): string {
  const out: string[] = []
  const tierOf = (f: Finding) => effectiveTier(f, review[findingKey(f)])
  const byTier = Object.fromEntries(TIER_ORDER.map((t) => [t, result.findings.filter((f) => tierOf(f) === t)])) as Record<Tier, Finding[]>
  const funnel = computeFunnel(result.findings, review)
  const actions = actionPlan(result, review)
  const fixable = actions.filter((a) => a.plan.to && a.plan.command)
  const unfixable = actions.filter((a) => !a.plan.to || !a.plan.command)
  const ctx = result.context
  const decided = result.findings.filter((f) => {
    const r = review[findingKey(f)]
    return r && (r.ai || isLowered(f, r))
  })

  const sections = ['Summary', 'Action plan', ...(ctx?.entryPoints.length ? ['Architecture'] : []), 'Findings', 'Reviewer decisions', 'How to read this report']
  const title = (i: number) => `${i + 1}. ${sections[i]}`
  const h2 = (name: string) => title(sections.indexOf(name))

  // ---- title and verdict ----
  out.push(`# Vulnera security report: ${md(projectName)}`)
  out.push('')
  if (source === 'mock') {
    out.push('> [!WARNING]')
    out.push('> **Demo data.** Illustrative results, not a real scan.')
    out.push('')
  }
  const now = byTier.FIX_NOW.length
  const verdict =
    now > 0
      ? `**${now} ${now === 1 ? 'vulnerability needs' : 'vulnerabilities need'} fixing today.** Start with the action plan below.`
      : byTier.FIX_SPRINT.length > 0
        ? `**Nothing needs an emergency fix.** ${byTier.FIX_SPRINT.length} high-risk ${byTier.FIX_SPRINT.length === 1 ? 'finding' : 'findings'} should be fixed this sprint.`
        : result.findings.length > 0
          ? '**Nothing urgent.** The remaining findings can go into the backlog.'
          : '**No known vulnerabilities** in the scanned packages.'
  out.push(`> ${verdict}`)
  out.push('')
  out.push('| | |')
  out.push('|---|---|')
  out.push(`| **Project** | ${md(projectName)}${result.repo ? ` ([${md(`${result.repo.owner}/${result.repo.name}`)}](https://github.com/${encodeURIComponent(result.repo.owner)}/${encodeURIComponent(result.repo.name)}))` : ''} |`)
  out.push(`| **Scanned** | ${reportDate(result.scannedAt)} |`)
  out.push(`| **Packages checked** | ${result.packageCount} |`)
  out.push(`| **Findings** | ${result.findings.length} |`)
  out.push(`| **AI code check** | ${result.aiStatus === 'ok' ? 'On' : result.aiStatus === 'disabled' ? 'Off (rules only)' : 'Failed (rules only)'} |`)
  out.push('')
  out.push('**Contents**')
  out.push('')
  sections.forEach((_, i) => out.push(`${i + 1}. [${sections[i]}](${anchor(title(i))})`))
  out.push('')

  // ---- 1. summary ----
  out.push(`## ${h2('Summary')}`)
  out.push('')
  out.push('| Priority | Findings | When | Meaning |')
  out.push('|---|---:|---|---|')
  for (const t of TIER_ORDER) out.push(`| ${tierName(t)} | **${byTier[t].length}** | ${TIER_WHEN[t]} | ${TIER_BLURB[t]} |`)
  out.push('')
  out.push(`**From ${funnel.total} alerts to ${funnel.fixNow} that matter now**`)
  out.push('')
  out.push('| Step | Count |')
  out.push('|---|---:|')
  out.push(`| Known vulnerabilities in your packages | ${funnel.total} |`)
  out.push(`| In production code (not dev-only) | ${funnel.production} |`)
  out.push(`| Your code calls the vulnerable function | ${funnel.usesApi} |`)
  out.push(`| Fix now | ${funnel.fixNow} |`)
  out.push('')

  // ---- 2. action plan ----
  out.push(`## ${h2('Action plan')}`)
  out.push('')
  if (fixable.length === 0) out.push('_No verified upgrades to apply._')
  else {
    out.push('Most urgent first. One upgrade often fixes several advisories. Every target version was re-checked against OSV.dev.')
    out.push('')
    out.push('| # | Package | Upgrade | Fixes | Priority |')
    out.push('|---:|---|---|---:|---|')
    fixable.forEach((a, i) =>
      out.push(`| ${i + 1} | ${code(a.plan.name)} | ${fixText(a.plan)} | ${a.findings.length} | ${tierName(a.tier)} |`),
    )
    out.push('')
    out.push('Run in this order:')
    out.push('')
    out.push(fenced(fixable.map((a) => `# ${a.plan.name} ${a.plan.from} -> ${a.plan.to} (${TIER_LABEL[a.tier]})\n${a.plan.command}`).join('\n\n'), 'bash'))
    out.push('')
  }
  if (unfixable.length) {
    out.push(`**No verified fix yet (${unfixable.length})**: watch these for a patched release, or replace the package.`)
    out.push('')
    for (const a of unfixable) out.push(`- ${code(`${a.plan.name}@${a.plan.from}`)}: ${a.findings.length} ${a.findings.length === 1 ? 'advisory' : 'advisories'} (${tierName(a.tier)})`)
    out.push('')
  }

  // ---- 3. architecture ----
  if (ctx?.entryPoints.length) {
    out.push(`## ${h2('Architecture')}`)
    out.push('')
    out.push('Who can reach the code, read from deployment files, docs and imports. Packages an attacker cannot easily reach move down one step (never below Plan, never for known-exploited bugs).')
    out.push('')
    out.push('| Entry point | Starts | Exposure | Why |')
    out.push('|---|---|---|---|')
    for (const e of ctx.entryPoints) out.push(`| ${cell(e.component)} | ${e.file ? code(e.file) : '—'} | ${EXPOSURE_TEXT[e.exposure].en} | ${cell(e.how)} |`)
    out.push('')
    if (ctx.protectedMounts.length) {
      out.push('**Behind login**')
      out.push('')
      for (const m of ctx.protectedMounts) out.push(`- ${code(m.prefix)} is protected by ${code(m.guard)} (${code(`${m.file}:${m.line}`)})`)
      out.push('')
    }
    if (ctx.conflicts.length) {
      out.push('> [!CAUTION]')
      out.push('> **Docs and code disagree**')
      for (const c of ctx.conflicts) out.push(`> - ${md(c)}`)
      out.push('')
    }
  }

  // ---- 4. findings ----
  out.push(`## ${h2('Findings')}`)
  out.push('')
  out.push('Every finding is listed. Fix now and Fix this sprint have full write-ups; Plan and Monitor are summarised in a table (full data in the JSON export).')
  out.push('')
  let n = 0
  for (const t of TIER_ORDER) {
    const items = byTier[t]
    out.push(`### ${tierName(t)} (${items.length})`)
    out.push('')
    if (items.length === 0) {
      out.push('_None._')
      out.push('')
      continue
    }
    out.push('| # | Package | Advisory | Severity | EPSS | KEV | Fix |')
    out.push('|---:|---|---|---|---:|---|---|')
    const first = n + 1
    items.forEach((f, i) =>
      out.push(
        `| ${first + i} | ${code(`${f.pkg.name}@${f.pkg.version}`)}${f.pkg.dev ? ' (dev)' : ''} | ${advisoryLink(f)}<br>${cell(f.advisory.summary)} | ${SEVERITY_LABEL[f.advisory.severity]} | ${formatEpss(f.enrichment.epss)} | ${f.enrichment.kev === true ? '**Yes**' : f.enrichment.kev === false ? 'No' : '—'} | ${fixText(planFor(result, f))} |`,
      ),
    )
    out.push('')
    if (DETAIL_TIERS.includes(t)) for (const f of items) out.push(...findingDetails(++n, f, review, result))
    else n += items.length
  }

  // ---- 5. reviewer decisions ----
  out.push(`## ${h2('Reviewer decisions')}`)
  out.push('')
  if (decided.length === 0) out.push('_No reviewer decisions recorded._')
  else {
    out.push('| Finding | Decision |')
    out.push('|---|---|')
    for (const f of decided) {
      const r = review[findingKey(f)]
      const parts: string[] = []
      if (r?.ai) parts.push(`AI verdict ${r.ai}`)
      if (isLowered(f, r)) parts.push(`lowered ${TIER_LABEL[f.tier]} → ${TIER_LABEL[effectiveTier(f, r)]}`)
      out.push(`| ${code(findingKey(f))} | ${parts.join('; ')} |`)
    }
  }
  out.push('')

  // ---- 6. method ----
  out.push(`## ${h2('How to read this report')}`)
  out.push('')
  out.push('- **Facts** come from [OSV.dev](https://osv.dev) (exact version match). **Exploit likelihood** is [FIRST EPSS](https://www.first.org/epss/); **known exploitation** is the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).')
  out.push('- **Priorities** follow fixed, published rules. Known-exploited (KEV) findings are always Fix now and can never be lowered.')
  out.push('- **AI** only reads your code to check whether it calls the vulnerable function. It can raise a priority, never add, remove or lower a finding, and every cited line is checked against the real file.')
  out.push('- **Only a person**, or quoted architecture facts (one step, never below Plan), can lower a priority.')
  out.push('- "No vulnerable usage found" and "Exposure unknown" are not proof of safety.')
  if (result.notes.length) {
    out.push('')
    out.push('**Notes from this scan**')
    out.push('')
    for (const note of result.notes) out.push(`- ${md(note)}`)
  }
  out.push('')
  out.push('---')
  out.push(`_Generated by Vulnera on ${reportDate(result.scannedAt)}._`)
  out.push('')
  return out.join('\n')
}
