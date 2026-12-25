<template>
  <div>
    <div class="page-header">
      <div>
        <h1 class="page-title">{{ t('routing') }}</h1>
        <p class="page-subtitle">Reorder priorities via drag-and-drop. Unmatched relay traffic always falls through to REJECT.</p>
      </div>
      <button class="btn btn-primary" @click="showModal = true">+ Add Rule</button>
    </div>

    <div class="banner banner-info">{{ t('rejectInvariant') }}</div>

    <div class="table-wrap">
      <table>
        <thead><tr><th>Priority</th><th>Name</th><th>Match</th><th>Outbound</th><th>{{ t('status') }}</th><th>{{ t('actions') }}</th></tr></thead>
        <tbody>
          <tr v-for="(r, idx) in rules" :key="r.id" draggable="true" @dragstart="dragIdx = idx" @dragover.prevent @drop="onDrop(idx)" style="cursor: grab">
            <td><strong>{{ r.priority }}</strong></td>
            <td>{{ r.name }}</td>
            <td><code>{{ JSON.stringify(r.match || {}) }}</code></td>
            <td><span class="badge badge-accent">{{ r.outbound_tag }}</span></td>
            <td><span class="badge badge-ok">{{ r.enabled ? 'enabled' : 'disabled' }}</span></td>
            <td><button v-if="!r.protected" class="btn btn-sm btn-danger" @click="del(r.id)">{{ t('delete') }}</button></td>
          </tr>
          <tr>
            <td><strong>∞</strong></td>
            <td>Mandatory catch-all (HK IX / Relays)</td>
            <td><code>unmatched relay users</code></td>
            <td><span class="badge badge-err">REJECT</span></td>
            <td><span class="badge badge-ok">enforced</span></td>
            <td>—</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div v-if="showModal" class="modal-backdrop" @click.self="showModal = false">
      <div class="modal">
        <h2 class="modal-title">Add Routing Rule</h2>
        <div class="field"><label>Name</label><input class="input" v-model="form.name" placeholder="User A -> Japan" /></div>
        <div class="field"><label>User Email Match</label><input class="input" v-model="form.user" placeholder="user-a@hk" /></div>
        <div class="field"><label>Outbound Tag</label><input class="input" v-model="form.outbound_tag" placeholder="jp-exit" /></div>
        <div class="modal-actions">
          <button class="btn" @click="showModal = false">{{ t('cancel') }}</button>
          <button class="btn btn-primary" @click="save">{{ t('save') }}</button>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api } from '../api/client'
import { t } from '../i18n/messages'

const rules = ref<any[]>([])
const dragIdx = ref<number | null>(null)
const showModal = ref(false)
const form = ref({ name: '', user: '', outbound_tag: 'reject' })

async function load() {
  const res = await api('/routing')
  rules.value = res.rules || []
}
async function save() {
  await api('/routing', {
    method: 'POST',
    body: JSON.stringify({ name: form.value.name, outbound_tag: form.value.outbound_tag, enabled: true, match: { users: form.value.user ? [form.value.user] : [] } }),
  })
  showModal.value = false
  await load()
}
async function onDrop(targetIdx: number) {
  if (dragIdx.value === null || dragIdx.value === targetIdx) return
  const list = [...rules.value]
  const [moved] = list.splice(dragIdx.value, 1)
  list.splice(targetIdx, 0, moved)
  rules.value = list
  dragIdx.value = null
  await api('/routing/reorder', { method: 'POST', body: JSON.stringify({ ids: list.map(r => r.id) }) })
  await load()
}
async function del(id: string) {
  await api(`/routing/${id}`, { method: 'DELETE' })
  await load()
}
onMounted(load)
</script>
