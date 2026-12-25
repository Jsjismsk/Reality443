<template>
  <div>
    <div class="page-header">
      <div>
        <h1 class="page-title">{{ t('yamlEditor') }}</h1>
        <p class="page-subtitle">Edit Mihomo YAML override templates with live validation, cycle detection, diffing, and secret masking.</p>
      </div>
      <div class="row-actions">
        <select class="select" style="width: auto" v-model="selectedId" @change="onSelect">
          <option v-for="tpl in templates" :key="tpl.id" :value="tpl.id">{{ tpl.name }} (v{{ tpl.current_version }})</option>
        </select>
        <button class="btn btn-sm" @click="openNewModal">+ {{ t('newTemplate') }}</button>
        <button v-if="selectedTemplate && !selectedTemplate.is_default" class="btn btn-sm btn-danger" @click="deleteTemplate">{{ t('delete') }}</button>
        <label style="display: inline-flex; align-items: center; gap: 6px; font-size: 13px; color: var(--text-muted)">
          <input type="checkbox" v-model="maskSecrets" @change="validate" /> {{ t('maskSecrets') }}
        </label>
      </div>
    </div>

    <div class="split-pane">
      <div>
        <div style="display: flex; align-items: center; justify-content: space-between; margin-bottom: 6px; min-height: 28px">
          <span style="font-size: 12px; font-weight: 600; color: var(--text-muted)">YAML OVERRIDE</span>
          <span style="font-size: 12px; color: var(--text-muted)">{{ editorLineCount }} lines · Tab = 2 spaces</span>
        </div>
        <div class="editor-shell">
          <div ref="editorGutter" class="line-nums" aria-hidden="true">
            <div v-for="n in editorLineCount" :key="n" class="line-num" :class="{ 'line-err': errorLines.has(n) }">{{ n }}</div>
          </div>
          <textarea
            ref="editorArea"
            v-model="content"
            spellcheck="false"
            wrap="off"
            @scroll="syncEditorScroll"
            @keydown.tab.prevent="insertTab"
          ></textarea>
        </div>
      </div>
      <div>
        <div style="display: flex; align-items: center; justify-content: space-between; margin-bottom: 6px; min-height: 28px">
          <span style="font-size: 12px; font-weight: 600; color: var(--text-muted)">FINAL SUBSCRIPTION PREVIEW</span>
          <button class="btn btn-sm" @click="copyPreview">{{ copyLabel }}</button>
        </div>
        <div class="editor-shell">
          <div ref="previewGutter" class="line-nums" aria-hidden="true">
            <div v-for="n in previewLineCount" :key="n" class="line-num">{{ n }}</div>
          </div>
          <textarea
            ref="previewArea"
            :value="previewText"
            readonly
            spellcheck="false"
            wrap="off"
            @scroll="syncPreviewScroll"
          ></textarea>
        </div>
      </div>
    </div>

    <div class="card" style="margin-top: 14px; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px">
      <div style="display: flex; gap: 10px; flex-wrap: wrap">
        <span class="badge" :class="validation.yaml_syntax_ok ? 'badge-ok' : 'badge-err'">{{ validation.yaml_syntax_ok ? '✓' : '✗' }} YAML Syntax</span>
        <span class="badge" :class="validation.mihomo_valid ? 'badge-ok' : 'badge-err'">{{ validation.mihomo_valid ? '✓' : '✗' }} Mihomo Schema</span>
        <span class="badge" :class="validation.refs_valid ? 'badge-ok' : 'badge-err'">{{ validation.refs_valid ? '✓' : '✗' }} Node Refs</span>
        <span class="badge" :class="validation.no_cycles ? 'badge-ok' : 'badge-err'">{{ validation.no_cycles ? '✓' : '✗' }} No Cycles</span>
      </div>
      <div class="row-actions">
        <button class="btn" @click="openHistory">{{ t('history') }}</button>
        <button class="btn" @click="openDiff">{{ t('diff') }}</button>
        <button class="btn" @click="validate">{{ t('check') }}</button>
        <button class="btn btn-primary" @click="publish">{{ t('savePublish') }}</button>
      </div>
    </div>

    <div v-if="validation.issues?.length" class="banner banner-err" style="margin-top: 12px">
      <div
        v-for="(iss, idx) in validation.issues"
        :key="idx"
        :style="iss.line ? 'cursor: pointer; text-decoration: underline dotted;' : ''"
        @click="iss.line && jumpToLine(iss.line)"
      >
        <strong>[{{ iss.category }}]</strong> <span v-if="iss.line">Line {{ iss.line }}: </span>{{ iss.message }}
      </div>
    </div>
    <div v-if="noticeError" class="banner banner-err" style="margin-top: 12px">{{ noticeError }}</div>
    <div v-if="notice" class="banner banner-info" style="margin-top: 12px">{{ notice }}</div>

    <!-- New Template Modal -->
    <div v-if="showNew" class="modal-backdrop" @click.self="showNew = false">
      <div class="modal">
        <h2 class="modal-title">{{ t('newTemplate') }}</h2>
        <div class="field"><label>Template Name</label><input class="input" v-model="newForm.name" placeholder="Mobile Routing" /></div>
        <div class="field"><label>Description (optional)</label><input class="input" v-model="newForm.description" placeholder="Custom Mihomo override" /></div>
        <label style="display: inline-flex; align-items: center; gap: 6px; font-size: 13px; color: var(--text-muted)">
          <input type="checkbox" v-model="newForm.cloneCurrent" /> Start from current template content
        </label>
        <div class="modal-actions">
          <button class="btn" @click="showNew = false">{{ t('cancel') }}</button>
          <button class="btn btn-primary" @click="createTemplate">{{ t('save') }}</button>
        </div>
      </div>
    </div>

    <!-- Revision History Modal -->
    <div v-if="showHistory" class="modal-backdrop" @click.self="showHistory = false">
      <div class="modal modal-lg">
        <h2 class="modal-title">Revision History</h2>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Version</th><th>Author</th><th>Comment</th><th>Time</th><th>Action</th></tr></thead>
            <tbody>
              <tr v-for="rev in revisions" :key="rev.id">
                <td><strong>v{{ rev.version }}</strong></td>
                <td>{{ rev.created_by }}</td>
                <td>{{ rev.comment }}</td>
                <td>{{ rev.created_at.replace('T', ' ').slice(0, 19) }}</td>
                <td><button class="btn btn-sm" @click="restore(rev.version)">{{ t('restore') }}</button></td>
              </tr>
            </tbody>
          </table>
        </div>
        <div class="modal-actions"><button class="btn" @click="showHistory = false">Close</button></div>
      </div>
    </div>

    <!-- Diff Modal -->
    <div v-if="showDiff" class="modal-backdrop" @click.self="showDiff = false">
      <div class="modal modal-lg">
        <h2 class="modal-title">Diff vs Current Published Revision</h2>
        <pre style="background: var(--bg); padding: 12px; border-radius: 8px; max-height: 420px; overflow: auto; font-size: 12px; border: 1px solid var(--border)"><div v-for="(l, i) in diffLines" :key="i" :class="l.type === 'add' ? 'diff-add' : l.type === 'del' ? 'diff-del' : ''">{{ l.type === 'add' ? '+' : l.type === 'del' ? '-' : ' ' }} {{ l.text }}</div></pre>
        <div class="modal-actions"><button class="btn" @click="showDiff = false">Close</button></div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import { api } from '../api/client'
import { t } from '../i18n/messages'

const BASIC_SKELETON = `mode: rule
ipv6: true
mixed-port: 7890
allow-lan: false
log-level: info

proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - __ALL_PROXIES__
      - DIRECT

rules:
  - GEOIP,LAN,DIRECT,no-resolve
  - GEOIP,CN,DIRECT
  - MATCH,PROXY
`

const templates = ref<any[]>([])
const selectedId = ref('')
const content = ref('')
const maskSecrets = ref(true)
const notice = ref('')
const noticeError = ref('')
const copyLabel = ref(t('copyPreview'))
const validation = ref<any>({ yaml_syntax_ok: true, mihomo_valid: true, refs_valid: true, no_cycles: true, issues: [], preview_yaml: '' })
const showHistory = ref(false)
const revisions = ref<any[]>([])
const showDiff = ref(false)
const diffLines = ref<any[]>([])
const showNew = ref(false)
const newForm = ref({ name: '', description: '', cloneCurrent: true })

const editorGutter = ref<HTMLElement | null>(null)
const editorArea = ref<HTMLTextAreaElement | null>(null)
const previewGutter = ref<HTMLElement | null>(null)
const previewArea = ref<HTMLTextAreaElement | null>(null)

let debounceTimer: ReturnType<typeof setTimeout> | null = null
let copyTimer: ReturnType<typeof setTimeout> | null = null
let suppressWatch = false

const selectedTemplate = computed(() => templates.value.find(x => x.id === selectedId.value))
const previewText = computed(() => validation.value.preview_yaml || '')
const editorLineCount = computed(() => Math.max(1, content.value.split('\n').length))
const previewLineCount = computed(() => Math.max(1, previewText.value.split('\n').length))
const errorLines = computed(() => {
  const s = new Set<number>()
  for (const iss of validation.value.issues || []) {
    if (iss.line && iss.line > 0) s.add(Number(iss.line))
  }
  return s
})

watch(content, () => {
  if (suppressWatch) return
  if (debounceTimer) clearTimeout(debounceTimer)
  debounceTimer = setTimeout(() => {
    validate()
  }, 450)
})

function syncEditorScroll() {
  if (editorGutter.value && editorArea.value) {
    editorGutter.value.scrollTop = editorArea.value.scrollTop
  }
}

function syncPreviewScroll() {
  if (previewGutter.value && previewArea.value) {
    previewGutter.value.scrollTop = previewArea.value.scrollTop
  }
}

function insertTab(ev: KeyboardEvent) {
  const el = editorArea.value
  if (!el) return
  ev.preventDefault()
  const start = el.selectionStart
  const end = el.selectionEnd
  content.value = content.value.slice(0, start) + '  ' + content.value.slice(end)
  nextTick(() => {
    el.selectionStart = el.selectionEnd = start + 2
  })
}

function jumpToLine(line: number) {
  const el = editorArea.value
  if (!el || line < 1) return
  const lines = content.value.split('\n')
  const clamped = Math.min(line, lines.length)
  let offset = 0
  for (let i = 0; i < clamped - 1; i++) offset += lines[i].length + 1
  el.focus()
  el.setSelectionRange(offset, offset + (lines[clamped - 1]?.length || 0))
  const targetScroll = Math.max(0, (clamped - 4) * 20)
  el.scrollTop = targetScroll
  syncEditorScroll()
}

async function copyPreview() {
  if (!previewText.value) return
  await navigator.clipboard?.writeText(previewText.value).catch(() => {})
  copyLabel.value = t('copied')
  if (copyTimer) clearTimeout(copyTimer)
  copyTimer = setTimeout(() => { copyLabel.value = t('copyPreview') }, 1500)
}

async function load(keepSelection = false) {
  const res = await api('/overrides')
  templates.value = res.templates || []
  if (templates.value.length && (!keepSelection || !templates.value.some(x => x.id === selectedId.value))) {
    selectedId.value = templates.value[0].id
    suppressWatch = true
    content.value = templates.value[0].content
    await nextTick()
    suppressWatch = false
    await validate()
  }
}

async function onSelect() {
  const tpl = templates.value.find(x => x.id === selectedId.value)
  if (!tpl) return
  suppressWatch = true
  content.value = tpl.content
  await nextTick()
  suppressWatch = false
  await validate()
}

async function validate() {
  notice.value = ''
  noticeError.value = ''
  try {
    validation.value = await api('/overrides/validate', {
      method: 'POST',
      body: JSON.stringify({ content: content.value, mask_secrets: maskSecrets.value }),
    })
  } catch (e: any) {
    noticeError.value = e.message
  }
}

async function publish() {
  notice.value = ''
  noticeError.value = ''
  if (!selectedId.value) return
  try {
    const res = await api(`/overrides/${selectedId.value}`, {
      method: 'PUT',
      body: JSON.stringify({ content: content.value, comment: 'Published from YAML Editor' }),
    })
    validation.value = res.validation
    notice.value = `Published version v${res.current_version}`
    await load(true)
  } catch (e: any) {
    noticeError.value = e.message
    await validate()
  }
}

function openNewModal() {
  newForm.value = { name: '', description: '', cloneCurrent: true }
  showNew.value = true
}

async function createTemplate() {
  noticeError.value = ''
  const name = newForm.value.name.trim()
  if (!name) {
    noticeError.value = 'Template name is required.'
    return
  }
  try {
    const bodyContent = newForm.value.cloneCurrent && content.value.trim() ? content.value : BASIC_SKELETON
    const res = await api('/overrides', {
      method: 'POST',
      body: JSON.stringify({ name, description: newForm.value.description.trim(), content: bodyContent }),
    })
    showNew.value = false
    await load(true)
    selectedId.value = res.id
    await onSelect()
    notice.value = `Created template "${name}" (v1)`
  } catch (e: any) {
    noticeError.value = e.message
  }
}

async function deleteTemplate() {
  const tpl = selectedTemplate.value
  if (!tpl || tpl.is_default) return
  if (!confirm(`Delete template "${tpl.name}"?`)) return
  try {
    await api(`/overrides/${tpl.id}`, { method: 'DELETE' })
    selectedId.value = ''
    await load(false)
    notice.value = `Deleted template "${tpl.name}"`
  } catch (e: any) {
    noticeError.value = e.message
  }
}

async function openHistory() {
  revisions.value = (await api(`/overrides/${selectedId.value}/revisions`)).revisions || []
  showHistory.value = true
}

async function restore(version: number) {
  const res = await api(`/overrides/${selectedId.value}/restore`, { method: 'POST', body: JSON.stringify({ version }) })
  suppressWatch = true
  content.value = res.content
  await nextTick()
  suppressWatch = false
  showHistory.value = false
  notice.value = `Restored from v${version} as v${res.current_version}`
  await validate()
}

async function openDiff() {
  const tpl = templates.value.find(x => x.id === selectedId.value)
  if (!tpl) return
  const res = await api(`/overrides/${selectedId.value}/diff`, {
    method: 'POST',
    body: JSON.stringify({ from_version: tpl.current_version, new_content: content.value }),
  })
  diffLines.value = res.lines || []
  showDiff.value = true
}

onMounted(() => load(false))
onUnmounted(() => {
  if (debounceTimer) clearTimeout(debounceTimer)
  if (copyTimer) clearTimeout(copyTimer)
})
</script>
