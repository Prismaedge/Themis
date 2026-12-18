export function capturePasteSelection(event, editor) {
  if (!editor || typeof editor.value === 'string') return null
  const view = editor.ownerDocument?.defaultView || globalThis
  const selection = view.getSelection?.()
  return selection?.rangeCount ? selection.getRangeAt(0).cloneRange() : null
}

function dispatchInput(target, text) {
  const view = target.ownerDocument?.defaultView || globalThis
  const InputEventConstructor = view.InputEvent || globalThis.InputEvent
  const EventConstructor = view.Event || globalThis.Event
  const event = InputEventConstructor
    ? new InputEventConstructor('input', { bubbles: true, inputType: 'insertFromPaste', data: text })
    : new EventConstructor('input', { bubbles: true })
  target.dispatchEvent?.(event)
}

function insertIntoTextControl(target, text) {
  const value = String(target.value || '')
  const start = Number.isInteger(target.selectionStart) ? target.selectionStart : value.length
  const end = Number.isInteger(target.selectionEnd) ? target.selectionEnd : start
  const next = value.slice(0, start) + text + value.slice(end)
  const setter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(target), 'value')?.set
  if (setter) setter.call(target, next)
  else target.value = next
  target.focus?.()
  target.setSelectionRange?.(start + text.length, start + text.length)
  dispatchInput(target, text)
  return true
}

export function insertPastedText(editor, range, text) {
  if (!editor || !text) return false
  if (typeof editor.value === 'string') return insertIntoTextControl(editor, text)
  if (!range || !editor.ownerDocument) return false
  const document = editor.ownerDocument
  const view = document.defaultView || globalThis
  const selection = view.getSelection?.()
  if (!selection) return false
  editor.focus?.()
  selection.removeAllRanges()
  selection.addRange(range)
  range.deleteContents()
  const node = document.createTextNode(text)
  range.insertNode(node)
  range.setStartAfter(node)
  range.collapse(true)
  selection.removeAllRanges()
  selection.addRange(range)
  dispatchInput(editor, text)
  return true
}
