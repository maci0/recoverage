import { defineRule } from "@oxlint/plugins";

import { reflectMethodOf } from "../shared/reflect-method.ts";

const REFLECT_METHODS = ["apply"] as const;

/** Ban Reflect.apply, which bypasses ordinary typed function calls. */
export const noReflectApplyRule = defineRule({
  meta: {
    type: "problem",
    docs: {
      description:
        "Disallow Reflect.apply; call typed functions directly or model dynamic dispatch behind an interface.",
    },
    messages: {
      reflectApply:
        "Replace `Reflect.apply` with a typed function call. Model dynamic dispatch behind a named interface.",
    },
  },
  createOnce(context) {
    return {
      CallExpression(node) {
        if (node.callee.type === "Super" || node.callee.type === "V8IntrinsicExpression") return;
        if (reflectMethodOf(context.sourceCode, node.callee, REFLECT_METHODS) === "apply") {
          context.report({ node, messageId: "reflectApply" });
        }
      },
    };
  },
});
