import type { ComponentChildren } from "preact";

import { splitRequest } from "@/lib/format";

/** A message for the reader, with the request id a refusal carries on its own
 * line in the small size: it is for whoever reads the server's log. */
export function Message({ text }: { text: string }): ComponentChildren {
  const { body, request } = splitRequest(text);
  return (
    <>
      {body}
      {request === null ? null : <span className="block text-micro text-text-muted">Request {request}</span>}
    </>
  );
}
