import { useEffect, useRef, useState } from 'react'
import { Icon } from '../ui/Icon'

export type ReportFormat = 'md' | 'pdf'

const OPTIONS: { format: ReportFormat; title: string; ext: string; desc: string }[] = [
  { format: 'pdf', title: 'PDF', ext: '.pdf', desc: 'Formatted for sharing, email and printing.' },
  { format: 'md', title: 'Markdown', ext: '.md', desc: 'Plain text for GitHub, Notion or a ticket.' },
]

/**
 * "Download report" popup: pick .md or .pdf. Uses the native <dialog> for focus trapping, Esc to close and
 * screen reader semantics. `onPick` may be async (the PDF library loads on demand); errors are shown inline.
 */
export function DownloadReportDialog({ open, onClose, onPick }: { open: boolean; onClose(): void; onPick(format: ReportFormat): Promise<void> | void }) {
  const ref = useRef<HTMLDialogElement>(null)
  const [busy, setBusy] = useState<ReportFormat | null>(null)
  const [error, setError] = useState('')

  useEffect(() => {
    const d = ref.current
    if (!d) return
    if (open && !d.open) {
      setError('')
      d.showModal()
    } else if (!open && d.open) d.close()
  }, [open])

  async function pick(format: ReportFormat) {
    setBusy(format)
    setError('')
    try {
      await onPick(format)
      onClose()
    } catch {
      setError('Could not create the file. Try again, or download the other format.')
    } finally {
      setBusy(null)
    }
  }

  return (
    <dialog
      ref={ref}
      className="dl-dialog"
      aria-labelledby="dl-dialog-h"
      onClose={onClose}
      onCancel={(e) => {
        if (busy) e.preventDefault()
      }}
      onClick={(e) => {
        if (e.target === e.currentTarget && !busy) onClose() // click on the backdrop
      }}
    >
      <div className="dl-dialog__body">
        <div className="dl-dialog__head">
          <h2 id="dl-dialog-h">Download report</h2>
          <button type="button" className="btn btn--ghost dl-dialog__close" onClick={onClose} disabled={!!busy} aria-label="Close">
            <Icon name="x" size={16} />
          </button>
        </div>
        <p className="subtle">Choose a format.</p>
        <div className="dl-dialog__options">
          {OPTIONS.map((o) => (
            <button key={o.format} type="button" className="dl-option" onClick={() => pick(o.format)} disabled={!!busy} aria-busy={busy === o.format}>
              <Icon name={o.format === 'pdf' ? 'report' : 'file'} size={20} />
              <span className="dl-option__text">
                <span className="dl-option__title">
                  {o.title} <span className="mono">{o.ext}</span>
                </span>
                <span className="dl-option__desc">{busy === o.format ? 'Preparing the file…' : o.desc}</span>
              </span>
              <Icon name="download" size={16} />
            </button>
          ))}
        </div>
        <p className="dl-dialog__error" role="alert">
          {error}
        </p>
      </div>
    </dialog>
  )
}
