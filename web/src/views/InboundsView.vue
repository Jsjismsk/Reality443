<template>
  <div>
    <div class="page-header">
      <div>
        <h1 class="page-title">{{ t('inbounds') }}</h1>
        <p class="page-subtitle">XHTTP defaults to mode <code>auto</code> with Caddy h2c & keepalive tuning to eliminate mobile CGNAT stalls.</p>
      </div>
      <button class="btn btn-primary" @click="showModal = true">+ Add Inbound</button>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>Tag</th><th>Node</th><th>Protocol</th><th>Network / Mode</th><th>Port</th><th>Users</th><th>{{ t('status') }}</th><th>{{ t('actions') }}</th></tr>
        </thead>
        <tbody>
          <tr v-if="!inbounds.length"><td colspan="8" style="text-align: center; color: var(--text-muted); padding: 24px">No inbounds configured.</td></tr>
          <tr v-for="ib in inbounds" :key="ib.id">
            <td><strong>{{ ib.tag }}</strong></td>
            <td><code>{{ ib.node_id }}</code></td>
            <td>{{ ib.protocol.toUpperCase() }}</td>
            <td>{{ ib.network }} <span v-if="ib.mode" class="badge badge-accent">{{ ib.mode }}</span></td>
            <td>{{ ib.port }}</td>
            <td>{{ ib.user_count }}</td>
            <td><span class="badge" :class="ib.enabled ? 'badge-ok' : 'badge-muted'">{{ ib.enabled ? 'active' : 'disabled' }}</span></td>
            <td class="row-actions">
              <button class="btn btn-sm" @click="cloneIb(ib.id)">Clone</button>
              <button class="btn btn-sm btn-danger" @click="delIb(ib.id)">{{ t('delete') }}</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <div v-if="showModal" class="modal-backdrop" @click.self="showModal = false">
      <div class="modal">
        <h2 class="modal-title">Create Inbound</h2>
        <div class="field"><label>Tag</label><input class="input" v-model="form.tag" placeholder="HK-Entry" /></div>
        <div class="field">
          <label>Node</label>
          <select class="select" v-model="form.node_id">
            <option v-for="n in nodes" :key="n.id" :value="n.id">{{ n.icon }} {{ n.name }}</option>
          </select>
        </div>
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px">
          <div class="field"><label>Protocol</label>
            <select class="select" v-model="form.protocol">
              <option value="vless">VLESS</option>
              <option value="hysteria">Hysteria 2</option>
              <option value="shadowsocks">Shadowsocks 2022</option>
              <option value="socks">SOCKS5</option>
            </select>
          </div>
          <div class="field"><label>Network</label>
            <select class="select" v-model="form.network">
              <option value="xhttp">XHTTP (h2c stable)</option>
              <option value="tcp">TCP / REALITY</option>
              <option value="hysteria">QUIC / HY2</option>
            </select>
          </div>
        </div>
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px">
          <div class="field"><label>Port</label><input class="input" type="number" v-model.number="form.port" /></div>
          <div class="field" v-if="form.network === 'xhttp'"><label>XHTTP Mode</label>
            <select class="select" v-model="form.mode">
              <option value="auto">auto (recommended, direct TLS)</option>
              <option value="stream-one">stream-one</option>
              <option value="stream-up">stream-up</option>
              <option value="packet-up">packet-up (CDN only)</option>
            </select>
          </div>
        </div>
        <div class="field"><label>Domain</label><input class="input" v-model="form.domain" placeholder="hk.example.com" /></div>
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

const inbounds = ref<any[]>([])
const nodes = ref<any[]>([])
const showModal = ref(false)
const form = ref({ tag: 'HK-Entry', node_id: '', protocol: 'vless', network: 'xhttp', security: 'none', listen: '127.0.0.1', port: 18443, domain: '', mode: 'auto' })

async function load() {
  const [ir, nr] = await Promise.all([api('/inbounds'), api('/nodes')])
  inbounds.value = ir.inbounds || []
  nodes.value = nr.nodes || []
  if (!form.value.node_id && nodes.value.length) form.value.node_id = nodes.value[0].id
}
async function create() {
  await api('/inbounds', { method: 'POST', body: JSON.stringify(form.value) })
  showModal.value = false
  await load()
}
async function cloneIb(id: string) {
  await api(`/inbounds/${id}/clone`, { method: 'POST' })
  await load()
}
async function delIb(id: string) {
  await api(`/inbounds/${id}`, { method: 'DELETE' })
  await load()
}
onMounted(load)
</script>
