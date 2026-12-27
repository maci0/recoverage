/* Where Icon.tsx gets a drawing from: the whole set, loaded with the
   component. An app that loads the set after its first page keeps a file of
   its own at this path and leaves this one out of its copy. The empty string
   draws nothing. */
import { ICON_PATHS, type IconName } from "./paths";

export function useDrawing(name: IconName): string {
  return ICON_PATHS[name];
}
