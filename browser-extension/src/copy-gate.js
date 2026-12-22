export function copySelection(root) {
  const selection = root?.getSelection?.() || root?.defaultView?.getSelection?.()
  return String(selection?.toString() || '')
}

export async function replayCopiedText(root, text) {
  const clipboard = root?.defaultView?.navigator?.clipboard || globalThis.navigator?.clipboard
  if (!clipboard || typeof clipboard.writeText !== 'function') return false
  await clipboard.writeText(text)
  return true
}
