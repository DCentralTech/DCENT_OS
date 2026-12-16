import { parse, type Container } from 'postcss';
import type { Plugin } from 'vite';

export function deduplicateCss(css: string): string {
  const sheet = parse(css);
  const seenBySelector = new Map<string, Set<string>>();

  function visit(container: Container, conditions: readonly string[] = []): void {
    // An identical declaration appearing later for the same selector and
    // conditions always wins. Preserve every distinct value and its order,
    // including vendor fallbacks, as well as nodes with other cascade scopes.
    for (const node of [...(container.nodes ?? [])].reverse()) {
      if (node.type === 'atrule' && node.nodes && ['media', 'supports'].includes(node.name)) {
        visit(node, [...conditions, node.name, node.params]);
        continue;
      }
      if (node.type !== 'rule' || !node.nodes.every(child => child.type === 'decl')) continue;

      const selectorKey = JSON.stringify([...conditions, node.selector]);
      const seen = seenBySelector.get(selectorKey) ?? new Set<string>();
      seenBySelector.set(selectorKey, seen);
      for (const declaration of [...node.nodes].reverse()) {
        const signature = declaration.toString();
        if (seen.has(signature)) declaration.remove();
        else seen.add(signature);
      }
      if (node.nodes.length === 0) node.remove();
    }
  }

  visit(sheet);
  return sheet.toString();
}

export function deduplicateDashboardCss(): Plugin {
  return {
    name: 'dcent-deduplicate-css',
    apply: 'build',
    enforce: 'post',
    generateBundle(_options, bundle) {
      for (const entry of Object.values(bundle)) {
        if (entry.type === 'asset' && entry.fileName.endsWith('.css') && typeof entry.source === 'string') {
          entry.source = deduplicateCss(entry.source);
        }
      }
    },
  };
}
