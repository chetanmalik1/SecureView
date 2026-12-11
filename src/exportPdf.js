/* Vasu: Filtered firewall events ko clean PDF file me export karne ka helper */
export function exportEventsToPdf(events, alerts = []) {
  const escapePdf = (text) =>
    String(text ?? '')
      .replace(/\\/g, '\\\\')
      .replace(/\(/g, '\\(')
      .replace(/\)/g, '\\)')
      .replace(/[^\x20-\x7E]/g, ' ')

  const linesPerPage = 42
  const rows = events.slice(0, 200).map((ev) => {
    const time = ev.timestamp ? new Date(ev.timestamp).toTimeString().split(' ')[0] : ''
    const src = String(ev.src_ip || '').padEnd(16, ' ')
    const dst = String(ev.dst_ip || '').padEnd(16, ' ')
    const port = String(ev.port ?? 0).padEnd(6, ' ')
    const proto = String(ev.protocol || 'TCP').padEnd(6, ' ')
    const act = (ev.action?.toUpperCase() === 'BLOCK' ? 'DENY' : (ev.action || 'ALLOW').toUpperCase()).padEnd(6, ' ')
    const bytes = String(ev.bytes || 0)
    return `${time.padEnd(10, ' ')} ${src} ${dst} ${port} ${proto} ${act} ${bytes}`
  })

  const pagesContent = []
  for (let i = 0; i < Math.max(1, rows.length); i += linesPerPage) {
    const chunk = rows.slice(i, i + linesPerPage)
    const cmds = []
    cmds.push('BT')
    cmds.push('/F1 12 Tf')
    cmds.push('40 755 Td')
    cmds.push(`(${escapePdf('SecureView SIEM - Firewall Events Report')}) Tj`)
    cmds.push('/F1 9 Tf')
    cmds.push('0 -16 Td')
    cmds.push(`(${escapePdf(`Generated: ${new Date().toISOString()}   Events: ${events.length}   Alerts: ${alerts.length}`)}) Tj`)
    cmds.push('/F2 8 Tf')
    cmds.push('0 -20 Td')
    cmds.push(`(${escapePdf('TIME       SOURCE IP        DEST IP          PORT   PROTO  ACTION BYTES')}) Tj`)
    cmds.push('0 -12 Td')
    cmds.push(`(${escapePdf('---------------------------------------------------------------------------')}) Tj`)
    for (const line of chunk) {
      cmds.push('0 -13 Td')
      cmds.push(`(${escapePdf(line)}) Tj`)
    }
    cmds.push('ET')
    pagesContent.push(cmds.join('\n'))
  }

  const objects = []
  const pageIds = []
  const font1Id = 3
  const font2Id = 4
  let nextId = 5

  for (const content of pagesContent) {
    const contentId = nextId++
    const pageId = nextId++
    pageIds.push(pageId)
    objects[contentId] = `<< /Length ${content.length} >>\nstream\n${content}\nendstream`
    objects[pageId] = `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 ${font1Id} 0 R /F2 ${font2Id} 0 R >> >> /Contents ${contentId} 0 R >>`
  }

  objects[1] = '<< /Type /Catalog /Pages 2 0 R >>'
  objects[2] = `<< /Type /Pages /Kids [${pageIds.map((id) => `${id} 0 R`).join(' ')}] /Count ${pageIds.length} >>`
  objects[font1Id] = '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>'
  objects[font2Id] = '<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>'

  let pdf = '%PDF-1.4\n'
  const offsets = [0]
  for (let id = 1; id < objects.length; id++) {
    offsets[id] = pdf.length
    pdf += `${id} 0 obj\n${objects[id]}\nendobj\n`
  }

  const xrefOffset = pdf.length
  pdf += `xref\n0 ${objects.length}\n0000000000 65535 f \n`
  for (let id = 1; id < objects.length; id++) {
    pdf += `${String(offsets[id]).padStart(10, '0')} 00000 n \n`
  }
  pdf += `trailer\n<< /Size ${objects.length} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF`

  const blob = new Blob([pdf], { type: 'application/pdf' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = 'secureview-events.pdf'
  document.body.appendChild(link)
  link.click()
  document.body.removeChild(link)
  URL.revokeObjectURL(url)
}

