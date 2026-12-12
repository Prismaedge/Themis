export function stageFiles(event) {
  const files = Object.freeze([...(event.target?.files || event.dataTransfer?.files || [])])
  if (!files.length) return files
  event.preventDefault()
  event.stopImmediatePropagation()
  if (event.target?.matches?.('input[type="file"]')) event.target.value = ''
  return files
}

export function restoreFiles(target, files) {
  const transfer = new DataTransfer()
  for (const file of files) transfer.items.add(file)
  target.files = transfer.files
}

export function replayFileAction(event, files) {
  if (event.target?.matches?.('input[type="file"]')) {
    restoreFiles(event.target, files)
    event.target.dispatchEvent(new Event('change', { bubbles: true }))
    return
  }
  const transfer = new DataTransfer()
  for (const file of files) transfer.items.add(file)
  event.target.dispatchEvent(new DragEvent('drop', { bubbles: true, cancelable: true, dataTransfer: transfer }))
}
