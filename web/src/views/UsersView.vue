<template>
  <div>
    <div class="page-header">
      <div><h1 class="page-title">{{ t('users') }}</h1><p class="page-subtitle">End users, quotas, expiry dates, and subscription permissions.</p></div>
      <button class="btn btn-primary" @click="showModal = true">+ Add User</button>
    </div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Name</th><th>Email</th><th>Role</th><th>Quota</th><th>Expires</th><th>{{ t('status') }}</th><th>{{ t('actions') }}</th></tr></thead>
        <tbody>
          <tr v-if="!users.length"><td colspan="7" style="text-align: center; color: var(--text-muted); padding: 24px">No users created.</td></tr>
          <tr v-for="u in users" :key="u.id">
            <td><strong>{{ u.name }}</strong></td>
            <td><code>{{ u.email }}</code></td>
            <td><span class="badge badge-muted">{{ u.role }}</span></td>
            <td>{{ fmtBytes(u.traffic_used_bytes) }} / {{ u.traffic_limit_bytes ? fmtBytes(u.traffic_limit_bytes) : '∞' }}</td>
            <td>{{ u.expires_at ? u.expires_at.slice(0, 10) : 'Never' }}</td>
            <td><span class="badge" :class="u.enabled ? 'badge-ok' : 'badge-muted'">{{ u.enabled ? 'active' : 'disabled' }}</span></td>
            <td><button class="btn btn-sm btn-danger" @click="del(u.id)">{{ t('delete') }}</button></td>
          </tr>
        </tbody>
      </table>
    </div>
    <div v-if="showModal" class="modal-backdrop" @click.self="showModal = false">
      <div class="modal">
        <h2 class="modal-title">Add User</h2>
        <div class="field"><label>Name</label><input class="input" v-model="form.name" /></div>
        <div class="field"><label>Email</label><input class="input" v-model="form.email" /></div>
        <div class="field"><label>Quota (GB, 0 = unlimited)</label><input class="input" type="number" v-model.number="limitGB" /></div>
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
const users = ref<any[]>([])
const showModal = ref(false)
const limitGB = ref(0)
const form = ref({ name: '', email: '', role: 'user' })
const fmtBytes = (b: number) => b ? (b / (1024 ** 3)).toFixed(2) + ' GB' : '0 GB'
async function load() { users.value = (await api('/users')).users || [] }
async function save() {
  await api('/users', { method: 'POST', body: JSON.stringify({ ...form.value, traffic_limit_bytes: limitGB.value * 1024 ** 3 }) })
  showModal.value = false
  await load()
}
async function del(id: string) { await api(`/users/${id}`, { method: 'DELETE' }); await load() }
onMounted(load)
</script>
