<template>
  <div>
    <div class="page-header">
      <div><h1 class="page-title">{{ t('subscriptions') }}</h1><p class="page-subtitle">Mihomo YAML feeds with customizable node selection, ordering, and override templates.</p></div>
      <button class="btn btn-primary" @click="showModal = true">+ Create Subscription</button>
    </div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Name</th><th>Nodes</th><th>Override Template</th><th>URL</th><th>{{ t('status') }}</th><th>{{ t('actions') }}</th></tr></thead>
        <tbody>
          <tr v-if="!subs.length"><td colspan="6" style="text-align: center; color: var(--text-muted); padding: 24px">No subscriptions yet.</td></tr>
          <tr v-for="s in subs" :key="s.id">
            <td><strong>{{ s.name }}</strong></td>
            <td>{{ s.node_count }}</td>
            <td>{{ s.override_template_name || 'None' }}</td>
            <td><code>{{ origin }}{{ s.sub_url }}</code></td>
            <td><span class="badge" :class="s.enabled ? 'badge-ok' : 'badge-muted'">{{ s.enabled ? 'enabled' : 'disabled' }}</span></td>
            <td class="row-actions">
              <button class="btn btn-sm" @click="copy(origin + s.sub_url)">Copy</button>
              <button class="btn btn-sm" @click="resetToken(s.id)">Reset Token</button>
              <button class="btn btn-sm btn-danger" @click="del(s.id)">{{ t('delete') }}</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <div v-if="showModal" class="modal-backdrop" @click.self="showModal = false">
      <div class="modal">
        <h2 class="modal-title">Create Mihomo Subscription</h2>
        <div class="field"><label>Name</label><input class="input" v-model="form.name" placeholder="Primary Daily" /></div>
        <div class="field"><label>Override Template</label>
          <select class="select" v-model="form.override_template_id">
            <option value="">No override</option>
            <option v-for="tpl in templates" :key="tpl.id" :value="tpl.id">{{ tpl.name }}</option>
          </select>
        </div>
        <div class="modal-actions">
          <button class="btn" @click="showModal = false">{{ t('cancel') }}</button>
          <button class="btn btn-primary" @click="create">{{ t('save') }}</button>
        </div>
      </div>
    </div>
  </div>
</template>
<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api } from '../api/client'
import { t } from '../i18n/messages'
const subs = ref<any[]>([])
const templates = ref<any[]>([])
const showModal = ref(false)
const origin = window.location.origin
const form = ref({ name: '', override_template_id: '' })
async function load() {
  const [sr, tr] = await Promise.all([api('/subscriptions'), api('/overrides')])
  subs.value = sr.subscriptions || []
  templates.value = tr.templates || []
  if (!form.value.override_template_id && templates.value.length) form.value.override_template_id = templates.value[0].id
}
async function create() {
  await api('/subscriptions', { method: 'POST', body: JSON.stringify(form.value) })
  showModal.value = false
  await load()
}
async function resetToken(id: string) {
  await api(`/subscriptions/${id}/reset-token`, { method: 'POST' })
  await load()
}
async function del(id: string) { await api(`/subscriptions/${id}`, { method: 'DELETE' }); await load() }
function copy(txt: string) { navigator.clipboard?.writeText(txt) }
onMounted(load)
</script>
