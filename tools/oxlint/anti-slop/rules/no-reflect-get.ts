import { defineRule } from "@oxlint/plugins";

import { reflectMethodOf } from "../shared/reflect-method.ts";

const REFLECT_METHODS = ["get", "call", "construct"] as const;
type ReflectMethod = (typeof REFLECT_METHODS)[number];

const REPORT: Record<ReflectMethod, string> = {
  get: "reflectGet",
  call: "reflectCall",
  construct: "reflectConstruct",
};

/**
 * Ban Reflect.get / Reflect.call / Reflect.construct, which bypass ordinary
 * property access and construction and with them useful type evidence.
 *
 * `Reflect.apply` is banned by its sibling rule.  `call` and `construct` were
 * let through by a narrower spelling of this ban (the `get` arm only), so a
 * dynamic dispatch that the apply arm refused walked around it through the
 * function's own `.call` spelling — the gate passed a change of exactly the
 * shape it exists to refuse.
 */
export const noReflectGetRule = defineRule({
  meta: {
    type: "problem",
    docs: {
      description:
        "Disallow Reflect.get, Reflect.call and Reflect.construct; use typed property access, a typed call, or a named constructor, and parse dynamic input into a domain type.",
    },
    messages: {
      reflectGet:
        "Replace `Reflect.get` with typed property access. Parse dynamic input into a named domain type before reading it.",
      reflectCall:
        "Replace `Reflect.call` with a typed function call. Model dynamic dispatch behind a named interface.",
      reflectConstruct:
        "Replace `Reflect.construct` with a named constructor or factory. Model dynamic construction behind a named interface.",
    },
  },
  createOnce(context) {
    return {
      CallExpression(node) {
        if (node.callee.type === "Super" || node.callee.type === "V8IntrinsicExpression") return;
        // One probe names the method (see `shared/reflect-method.ts`): the
        // three spellings used to each re-run the global-Reflect and scope
        // walk, so a `Reflect.apply`-shaped or plain call paid the walk
        // three times per CallExpression over the whole linted tree.
        const method = reflectMethodOf(context.sourceCode, node.callee, REFLECT_METHODS);
        if (method === "get" || method === "call" || method === "construct") {
          context.report({ node, messageId: REPORT[method] });
        }
      },
    };
  },
});
