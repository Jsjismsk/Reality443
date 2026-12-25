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
        <label style="display: inline-flex; align-items: center; gap: 6px; font-size: 13px; color: var(--text-muted)">
          <input type="checkbox" v-model="maskSecrets" @change="validate" /> {{ t('maskSecrets') }}
        </label>
      </div>
    </div>

    <div class="split-pane">
      <div>
        <div style="font-size: 12px; font-weight: 600; color: var(--text-muted); margin-bottom: 6px">YAML OVERRIDE</div>
        <div class="editor-shell">
          <div class="line-nums">{{ lineNumbers }}</div>
          <textarea v-model="content" spellcheck="false"></textarea>
        </div>
      </div>
      <div>
        <div style="font-size: 12px; font-weight: 600; color: var(--text-muted); margin-bottom: 6px">FINAL SUBSCRIPTION PREVIEW</div>
        <div class="editor-shell">
          <textarea :value="validation.preview_yaml || ''" readonly spellcheck="false"></textarea>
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
      <div v-for="(iss, idx) in validation.issues" :key="idx">
        <strong>[{{ iss.category }}]</strong> <span v-if="iss.line">Line {{ iss.line }}: </span>{{ iss.message }}
      </div>
    </div>
    <div v-if="notice" class="banner banner-info" style="margin-top: 12px">{{ notice }}</div>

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
import { computed, onMounted, ref } from 'vue'
import { api } from '../api/client'
import { t } from '../i18n/messages'

const templates = ref<any[]>([])
const selectedId = ref('')
const content = ref('')
const maskSecrets = ref(true)
const notice = ref('')
const validation = ref<any>({ yaml_syntax_ok: true, mihomo_valid: true, refs_valid: true, no_cycles: true, issues: [], preview_yaml: '' })
const showHistory = ref(false)
const revisions = ref<any[]>([])
const showDiff = ref(false)
const diffLines = ref<any[]>([])

const lineNumbers = computed(() => {
  const n = Math.max(1, content.value.split('\n').length)
  return Array.from({ length: n }, (_, i) => i + 1).join('\n')
})

async function load() {
  const res = await api('/overrides')
  templates.value = res.templates || []
  if (templates.value.length && !selectedId.value) {
    selectedId.value = templates.value[0].id
    content.value = templates.value[0].content
    await validate()
  }
}

function onSelect() {
  const tpl = templates.value.find(x => x.id === selectedId.value)
  if (tpl) { content.value = tpl.content; validate() }
}

async function validate() {
  notice.value = ''
  validation.value = await api('/overrides/validate', {
    method: 'POST',
    body: JSON.stringify({ content: content.value, mask_secrets: maskSecrets.value }),
  })
}

async function publish() {
  notice.value = ''
  try {
    const res = await api(`/overrides/${selectedId.value}`, {
      method: 'PUT',
      body: JSON.stringify({ content: content.value, comment: 'Published from YAML Editor' }),
    })
    validation.value = res.validation
    notice.value = `Published version v${res.current_version}`
    await load()
  } catch (e: any) {
    notice.value = e.message
  }
}

async function openHistory() {
  revisions.value = (await api(`/overrides/${selectedId.value}/revisions`)).revisions || []
  showHistory.value = true
}

async function restore(version: number) {
  const res = await api(`/overrides/${selectedId.value}/restore`, { method: 'POST', body: JSON.stringify({ version }) })
  content.value = res.content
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

onMounted(load)
</script>
