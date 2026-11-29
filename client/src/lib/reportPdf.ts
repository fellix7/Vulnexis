// PDF version of the triage report: the same content as buildMarkdown(), laid out for reading and printing.
// Loaded on demand (dynamic import) so jsPDF never weighs down the first page load.
import { jsPDF } from 'jspdf'
import { autoTable, type RowInput } from 'jspdf-autotable'
import type { Finding, ScanResult, Tier } from '../types'
import { EXPOSURE_TEXT } from './exposure'
import { computeFunnel } from './funnel'
import { depPath, formatEpss } from './format'
import { effectiveTier, findingKey, isLowered, type ReviewState } from './review'
import { SEVERITY_LABEL, TIER_LABEL, TIER_ORDER } from './tiers'

type RGB = [number, number, number]
const INK: RGB = [24, 24, 27]
const MUTED: RGB = [100, 100, 110]
const RULE: RGB = [212, 212, 216]
const ACCENT: RGB = [77, 124, 15] // brand lime, darkened so it reads on paper
const TIER_COLOR: Record<Tier, RGB> = {
  FIX_NOW: [185, 28, 28],
  FIX_SPRINT: [194, 65, 12],
  PLAN: [29, 78, 216],
  MONITOR: [82, 82, 91],
}
const M = 40 // page margin, pt

/**
 * The built-in PDF fonts only cover Latin-1. Map the typographic characters the report uses to plain
 * equivalents, flatten whitespace, and replace anything else outside Latin-1 (untrusted advisory text) with "?".
 */
export function pdfText(text: string): string {
  return text.split('\n').map(pdfLine).filter(Boolean).join('\n')
}

function pdfLine(text: string): string {
  return text
    .replace(/\s+/g, ' ')
    .replace(/[→⟶]/g, '->')
    .replace(/←/g, '<-')
    .replace(/≥/g, '>=')
    .replace(/≤/g, '<=')
    .replace(/[—–]/g, '-')
    .replace(/[‘’]/g, "'")
    .replace(/[“”]/g, '"')
    .replace(/…/g, '...')
    .replace(/•/g, '-')
    .replace(/[^\x20-\x7e\xa0-\xff]/g, '?')
    .trim()
}

function finalY(doc: jsPDF): number {
  return (doc as unknown as { lastAutoTable?: { finalY?: number } }).lastAutoTable?.finalY ?? M
}

export function buildPdf(result: ScanResult, review: ReviewState, opts: { projectName: string; demo: boolean }): Blob {
  const doc = new jsPDF({ unit: 'pt', format: 'a4' })
  const W = doc.internal.pageSize.getWidth()
  const H = doc.internal.pageSize.getHeight()
  let y = M

  const ensure = (space: number) => {
    if (y + space > H - M - 20) {
      doc.addPage()
      y = M
    }
  }
  const heading = (text: string, color: RGB = INK) => {
    ensure(48)
    y += 14
    doc.setFont('helvetica', 'bold').setFontSize(14).setTextColor(...color)
    doc.text(pdfText(text), M, y)
    y += 6
    doc.setDrawColor(...RULE).setLineWidth(0.6).line(M, y, W - M, y)
    y += 12
  }
  const para = (text: string, size = 9.5, color: RGB = INK, style: 'normal' | 'bold' | 'italic' = 'normal') => {
    doc.setFont('helvetica', style).setFontSize(size).setTextColor(...color)
    const lines = doc.splitTextToSize(pdfText(text), W - 2 * M) as string[]
    for (const line of lines) {
      ensure(size + 4)
      doc.text(line, M, y)
      y += size + 3.5
    }
  }
  const table = (head: string[], body: RowInput[], columnStyles: Record<number, object> = {}) => {
    autoTable(doc, {
      startY: y,
      head: [head],
      body,
      margin: { left: M, right: M, bottom: M + 20 },
      styles: { font: 'helvetica', fontSize: 8.5, cellPadding: 4, textColor: INK, lineColor: RULE, lineWidth: 0.4, valign: 'top' },
      headStyles: { fillColor: [244, 244, 245], textColor: INK, fontStyle: 'bold' },
      columnStyles,
    })
    y = finalY(doc) + 14
  }

  // ---- title block ----
  doc.setFillColor(...ACCENT).rect(0, 0, W, 6, 'F')
  doc.setFont('helvetica', 'bold').setFontSize(22).setTextColor(...INK)
  doc.text('Vulnera', M, y + 18)
  doc.setFont('helvetica', 'normal').setFontSize(12).setTextColor(...MUTED)
  doc.text('Dependency triage report', M + 92, y + 18)
  y += 40
  doc.setFont('helvetica', 'bold').setFontSize(13).setTextColor(...INK)
  doc.text(pdfText(opts.projectName), M, y)
  y += 16
  const scanned = new Date(result.scannedAt)
  const when = Number.isNaN(scanned.getTime()) ? result.scannedAt : scanned.toUTCString().replace(' GMT', ' UTC')
  const ai = result.aiStatus === 'ok' ? 'on' : result.aiStatus === 'disabled' ? 'off' : 'failed (rules only)'
  para(`Scanned ${when}  ·  ${result.packageCount} packages  ·  ${result.findings.length} findings  ·  AI code check ${ai}`, 9.5, MUTED)
  if (opts.demo) para('DEMO DATA. Not a real scan.', 10, TIER_COLOR.FIX_NOW, 'bold')
  y += 4

  // ---- summary ----
  heading('Summary')
  const byTier = (tier: Tier) => result.findings.filter((f) => effectiveTier(f, review[findingKey(f)]) === tier)
  const boxW = (W - 2 * M - 3 * 10) / 4
  ensure(60)
  TIER_ORDER.forEach((tier, i) => {
    const x = M + i * (boxW + 10)
    doc.setDrawColor(...TIER_COLOR[tier]).setLineWidth(1).roundedRect(x, y, boxW, 46, 4, 4, 'S')
    doc.setFont('helvetica', 'bold').setFontSize(18).setTextColor(...TIER_COLOR[tier])
    doc.text(String(byTier(tier).length), x + 10, y + 22)
    doc.setFont('helvetica', 'normal').setFontSize(9).setTextColor(...INK)
    doc.text(TIER_LABEL[tier], x + 10, y + 37)
  })
  y += 62
  const funnel = computeFunnel(result.findings, review)
  table(
    ['Funnel', 'Count'],
    [
      ['Known vulnerabilities', funnel.total],
      ['In production code', funnel.production],
      ['Your code calls the vulnerable function', funnel.usesApi],
      ['Fix now', funnel.fixNow],
    ],
    { 1: { halign: 'right', cellWidth: 60 } },
  )
  para(
    'AI assessments are advisory. AI never decides whether a package is vulnerable (that is an exact OSV.dev lookup), and only a person or quoted architecture facts can lower a priority (architecture: one step, never below Plan). Known-exploited (CISA KEV) findings are never lowered.',
    8.5,
    MUTED,
    'italic',
  )

  // ---- architecture ----
  const ctx = result.context
  if (ctx?.entryPoints.length) {
    heading('Architecture')
    table(
      ['Entry point', 'Starts', 'Exposure', 'Why'],
      ctx.entryPoints.map((e) => [pdfText(e.component), e.file ? pdfText(e.file) : '-', pdfText(EXPOSURE_TEXT[e.exposure].en), pdfText(e.how)]),
      { 0: { cellWidth: 80 }, 1: { cellWidth: 90 }, 2: { cellWidth: 90 } },
    )
    for (const m of ctx.protectedMounts) para(`${m.prefix} is behind ${m.guard} (${m.file}:${m.line})`, 9)
    for (const c of ctx.conflicts) para(`Docs vs code: ${c}`, 9, TIER_COLOR.FIX_SPRINT)
  }

  // ---- findings ----
  for (const tier of TIER_ORDER) {
    const items = byTier(tier)
    heading(`${TIER_LABEL[tier]} (${items.length})`, TIER_COLOR[tier])
    if (items.length === 0) {
      para('None.', 9, MUTED, 'italic')
      continue
    }
    table(
      ['Package', 'Advisory', 'Risk', 'Why this priority', 'Fix'],
      items.map((f) => findingRow(f, review, result)),
      { 0: { cellWidth: 92 }, 1: { cellWidth: 110 }, 2: { cellWidth: 78 }, 4: { cellWidth: 82 } },
    )
  }

  // ---- upgrade commands ----
  heading('Upgrade commands')
  const plans = [...result.plans].sort((a, b) => Number(!!a.viaParent) - Number(!!b.viaParent))
  if (plans.length === 0) para('No upgrades needed.', 9, MUTED, 'italic')
  else
    table(
      ['Package', 'Upgrade', 'Command'],
      plans.map((p) => [
        pdfText(`${p.name}@${p.from}`),
        p.to ? pdfText(`-> ${p.to}${p.jump ? ` (${p.jump})` : ''}${p.viaParent ? `, via ${p.viaParent}` : ''}`) : 'No verified fix available',
        { content: p.command ? pdfText(p.command) : '-', styles: { font: 'courier', fontSize: 8 } },
      ]),
      { 0: { cellWidth: 110 }, 1: { cellWidth: 120 } },
    )

  // ---- reviewer decisions ----
  heading('Reviewer decisions')
  const decided = result.findings.filter((f) => {
    const r = review[findingKey(f)]
    return r && (r.ai || isLowered(f, r))
  })
  if (decided.length === 0) para('No reviewer decisions recorded.', 9, MUTED, 'italic')
  else
    table(
      ['Finding', 'Decision'],
      decided.map((f) => {
        const r = review[findingKey(f)]
        const parts: string[] = []
        if (r?.ai) parts.push(`AI verdict ${r.ai}`)
        if (isLowered(f, r)) parts.push(`lowered ${TIER_LABEL[f.tier]} -> ${TIER_LABEL[effectiveTier(f, r)]}`)
        return [pdfText(findingKey(f)), parts.join('; ')]
      }),
    )

  // ---- notes ----
  if (result.notes.length) {
    heading('Notes')
    for (const n of result.notes) para(`- ${n}`, 9, MUTED)
  }

  // ---- footer on every page ----
  const pages = doc.getNumberOfPages()
  for (let i = 1; i <= pages; i++) {
    doc.setPage(i)
    doc.setDrawColor(...RULE).setLineWidth(0.5).line(M, H - M + 4, W - M, H - M + 4)
    doc.setFont('helvetica', 'normal').setFontSize(8).setTextColor(...MUTED)
    doc.text(pdfText(`Vulnera · ${opts.projectName}${opts.demo ? ' · DEMO DATA' : ''}`), M, H - M + 16)
    doc.text(`Page ${i} of ${pages}`, W - M, H - M + 16, { align: 'right' })
  }

  doc.setProperties({ title: pdfText(`Vulnera report: ${opts.projectName}`), creator: 'Vulnera' })
  return doc.output('blob')
}

const DUPLICATE_REASON = /^(EPSS\b|Severity:|Dev-only|Production dependency|Direct dependency|Transitive dependency|Via )/

function findingRow(f: Finding, review: ReviewState, result: ScanResult): RowInput {
  const r = review[findingKey(f)]
  const risk = [
    SEVERITY_LABEL[f.advisory.severity],
    `EPSS ${formatEpss(f.enrichment.epss)}`,
    f.enrichment.kev === true ? 'CISA KEV: exploited' : null,
    f.pkg.dev ? 'Dev only' : 'Production',
    f.pkg.direct ? 'Direct' : 'Transitive',
  ].filter(Boolean)
  // The scorer's reasons also list severity, EPSS, prod/dev, direct/transitive and the chain: the Risk and Package
  // columns already show those, so keep only the deciding reasons (KEV, exposure, AI code check, malicious).
  const why = f.reasons.filter((s) => !DUPLICATE_REASON.test(s)).map((s) => s.replace(/`/g, ''))
  if (f.ai && r?.ai) why.push(`Reviewer ${r.ai} the AI verdict.`)
  if (isLowered(f, r)) why.push(`Lowered by reviewer from ${TIER_LABEL[f.tier]}.`)
  if (why.length === 0) why.push('Severity and exploit likelihood (see Risk).')
  const plan = result.plans.find((p) => p.name === f.pkg.name && p.from === f.pkg.version)
  const fix = plan?.to ? `-> ${plan.to}${plan.viaParent ? ` via ${plan.viaParent}` : ''}` : 'No verified fix'
  const chain = depPath(f.pkg.path, f.pkg.name)
  return [
    pdfText(`${f.pkg.name}@${f.pkg.version}${chain.length > 1 ? `\nvia ${chain.slice(0, -1).join(' > ')}` : ''}`),
    pdfText(`${f.advisory.id}\n${f.advisory.summary}`),
    pdfText(risk.join('\n')),
    pdfText(why.join('\n')),
    pdfText(fix),
  ]
}
