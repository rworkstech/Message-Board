import { AlertIcon, InfoIcon } from "./Icons.jsx";

/**
 * The layout every tool page shares: a heading, the page's main card, and a side panel that
 * explains, step by step, what happens when you use the page.
 *
 *   eyebrow   small label above the title, e.g. "Passphrase messages"
 *   steps     list of nodes, shown as a numbered "How it works" list
 *   note      optional tip shown under the steps; noteTone "warning" makes it stand out
 */
export default function Page({ eyebrow, title, intro, steps = [], note, noteTone = "info", children }) {
  const NoteIcon = noteTone === "warning" ? AlertIcon : InfoIcon;
  return (
    <div className="page">
      <header className="page-head">
        {eyebrow && <p className="eyebrow">{eyebrow}</p>}
        <h1>{title}</h1>
        {intro && <p className="page-intro">{intro}</p>}
      </header>

      <div className="page-grid">
        <section className="card">{children}</section>

        {(steps.length > 0 || note) && (
          <aside className="side" aria-label="How this page works">
            {steps.length > 0 && (
              <div className="side-card">
                <h2>How it works</h2>
                <ol className="steps">
                  {steps.map((step, i) => (
                    <li key={i}>{step}</li>
                  ))}
                </ol>
              </div>
            )}
            {note && (
              <div className={`side-card note note-${noteTone}`}>
                <NoteIcon size={18} className="note-icon" />
                <div>{note}</div>
              </div>
            )}
          </aside>
        )}
      </div>
    </div>
  );
}
