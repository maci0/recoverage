import { createPortal, type ComponentChildren } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";

import { HighlightedCode, scrollToLine } from "@/components/HighlightedCode";
import { Button } from "@/components/ui/button";
import { CopyButton } from "@/components/ui/copy-button";
import { Icon } from "@/system/icons/Icon";
import type { HighlightLanguage } from "@/lib/highlight";

/** The expanded code viewer.
 *
 * A native `<dialog>` opened with `showModal()`, not a `<div role="dialog">`
 * with hand-rolled inert/trap/Escape: the platform dialog is what
 * guarantees the background is inert and unfocusable, Tab cycles inside
 * the modal, Escape fires `cancel` instead of reaching the map or search
 * behind it, and focus returns on close (WCAG 2.1.1 / 2.1.2 / 2.4.3).
 * The div spelling needed three document listeners, a generation-guarded
 * focus save and a region sweep to approximate that, and a missed cleanup
 * (unmount while open) left the whole page inert with no keyboard path
 * back.  The restore below stays because `showModal` returns focus to the
 * element that had it only when the dialog was opened from a focused
 * element in the same document order the browser recorded; naming the
 * opener explicitly keeps the Playwright-pinned semantics on every path,
 * including a reopen that supersedes a pending close. */

export type CodeModalProps = {
  open: boolean;
  title: string;
  text: string;
  language: HighlightLanguage;
  /** The line the window opens at, as the pane it came from does. */
  topLine?: number;
  onClose: () => void;
};

/** One id per dialog instance: the header text is the dialog's name, so the
 * visible title and the announced one cannot drift apart. */
let dialogSeq = 0;

export function CodeModal({
  open,
  title,
  text,
  language,
  topLine = 0,
  onClose,
}: CodeModalProps): ComponentChildren {
  const closeRef = useRef<HTMLButtonElement | null>(null);
  const bodyRef = useRef<HTMLDivElement | null>(null);
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const [titleId] = useState(() => {
    dialogSeq += 1;
    return `code-modal-title-${dialogSeq}`;
  });
  // The latest close callback for the lifetime `cancel`/`close` listeners:
  // `addEventListener` matches on function identity, so a handler rebuilt
  // per render would stack instead of replace.
  const latestClose = useRef(onClose);
  latestClose.current = onClose;

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!open || dialog === null) {
      return;
    }
    const opener = document.activeElement;
    if (!dialog.open) {
      dialog.showModal();
    }
    closeRef.current?.focus();
    const pane = bodyRef.current?.querySelector("pre") ?? null;
    if (bodyRef.current !== null && pane !== null) {
      scrollToLine(bodyRef.current, pane, text, topLine);
    }
    const onCancel = (event: Event): void => {
      // Escape: stop the native close from racing the React state flip, and
      // keep the key from also reaching the map/search behind the modal
      // (their Escapes clear the selection/query).  The close arm below
      // runs the single teardown.
      event.preventDefault();
      event.stopPropagation();
      latestClose.current();
    };
    // A browser may close the dialog without a cancelable `cancel` first (a
    // second Escape with no click between), and the state has to follow.
    const onCloseEvent = (): void => latestClose.current();
    dialog.addEventListener("cancel", onCancel);
    dialog.addEventListener("close", onCloseEvent);
    return () => {
      dialog.removeEventListener("cancel", onCancel);
      dialog.removeEventListener("close", onCloseEvent);
      if (dialog.open) {
        dialog.close();
      }
      // Here and not on the `close` event: that event is queued, and by the
      // time it fires this listener is gone and the dialog is out of the page,
      // which left the focus on <body>.
      if (opener instanceof HTMLElement && opener.isConnected) {
        opener.focus();
      }
    };
  }, [open]);

  if (!open) {
    return null;
  }

  return createPortal(
    <dialog
      ref={dialogRef}
      // `text-text`: a browser gives a dialog its own text color, black or white.
      className="modal code-window overflow-hidden rounded-panel border border-border bg-surface p-0 text-text shadow-lift backdrop:bg-scrim max-sm:rounded-none max-sm:border-0"
      aria-labelledby={titleId}
      onClick={(event) => {
        if (event.target === event.currentTarget) {
          onClose();
        }
      }}
    >
      <div className="code-window-body flex flex-col">
        <div className="modal-header flex items-center gap-3 border-b border-border bg-raised px-4 py-3">
          {/* An h2, not a span: the dialog is the page's top-level heading
              while open, and a span leaves heading navigation (WCAG 1.3.1)
              with no entry for the pane the reader opened. `m-0` resets the
              UA heading margin the span never had. */}
          <h2 id={titleId} dir="auto" className="modal-title m-0 min-w-0 font-mono text-data font-semibold wrap-anywhere">
            {title === "" ? "Code viewer" : title}
          </h2>
          <div className="modal-actions ms-auto flex gap-2">
            <CopyButton label="Copy" value={text} ariaLabel="Copy the code" />
            <Button ref={closeRef} className="modal-close" size="sm" onClick={onClose}>
              <Icon name="x" />
              Close
            </Button>
          </div>
        </div>
        {/* The body is the scroll container no other control reaches, so it
            is focusable and names itself: the long disassembly it holds cannot be
            scrolled from the keyboard otherwise (WCAG 2.1.1). The pane inside
            hands the region over to it rather than declaring a second,
            identically named one over the same content. */}
        <div
          ref={bodyRef}
          className="modal-body min-h-0 grow overflow-auto border-t-12 border-code bg-code"
          tabIndex={0}
          role="region"
          aria-label={title === "" ? "Code viewer" : `${title} pane`}
        >
          <HighlightedCode
            text={text}
            language={language}
            label={title === "" ? "Code viewer" : `${title} pane`}
            region={false}
          />
        </div>
      </div>
    </dialog>,
    document.body,
  );
}
