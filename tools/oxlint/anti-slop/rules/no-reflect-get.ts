import { defineRule } from "@oxlint/plugins";

import { isGlobalReflectMethodCall } from "../shared/reflect-method.ts";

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
        if (isGlobalReflectMethodCall(context.sourceCode, node.callee, "get")) {
          context.report({ node, messageId: "reflectGet" });
        } else if (isGlobalReflectMethodCall(context.sourceCode, node.callee, "call")) {
          context.report({ node, messageId: "reflectCall" });
        } else if (isGlobalReflectMethodCall(context.sourceCode, node.callee, "construct")) {
          context.report({ node, messageId: "reflectConstruct" });
        }
      },
    };
  },
});
