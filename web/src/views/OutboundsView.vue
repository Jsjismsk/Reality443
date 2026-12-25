<template>
  <div>
    <div class="page-header">
      <div>
        <h1 class="page-title">{{ t('outbounds') }}</h1>
        <p class="page-subtitle">Add landing exits from managed nodes, pasted share URIs, or manual protocol parameters.</p>
      </div>
      <button class="btn btn-primary" @click="showModal = true">+ Add Outbound</button>
    </div>

    <div class="table-wrap">
      <table>
        <thead><tr><th>Tag</th><th>Source</th><th>Protocol</th><th>Endpoint</th><th>Country</th><th>{{ t('status') }}</th><th>{{ t('actions') }}</th></tr></thead>
        <tbody>
          <tr v-if="!outbounds.length"><td colspan="7" style="text-align: center; color: var(--text-muted); padding: 24px">No outbounds configured.</td></tr>
          <tr v-for="ob in outbounds" :key="ob.id">
            <td><strong>{{ ob.tag }}</strong></td>
            <td><span class="badge badge-muted">{{ ob.source }}</span></td>
            <td>{{ ob.protocol }}</td>
            <td><code>{{ ob.address }}:{{ ob.port }}</code></td>
            <td>{{ ob.country_code || '—' }}</td>
            <td><span class="badge badge-ok">enabled</span></td>
            <td><button class="btn btn-sm btn-danger" @click="del(ob.id)">{{ t('delete') }}</button></td>
          </tr>
        </tbody>
      </table>
    </div>

    <div v-if="showModal" class="modal-backdrop" @click.self="showModal = false">
      <div class="modal">
        <h2 class="modal-title">Add Outbound</h2>
        <div class="tabs">
          <button class="tab" :class="{ active: tab === 'managed' }" @click="tab = 'managed'">Managed Node</button>
          <button class="tab" :class="{ active: tab === 'uri' }" @click="tab = 'uri'">Paste Share URI</button>
          <button class="tab" :class="{ active: tab === 'manual' }" @click="tab = 'manual'">Manual</button>
        </div>

        <div class="field"><label>Tag</label><input class="input" v-model="form.tag" placeholder="jp-exit" /></div>
        <div class="field"><label>Country Code (for failover policy)</label><input class="input" v-model="form.country_code" placeholder="JP / SG / US" /></div>

        <div v-if="tab === 'uri'" class="field">
          <label>Share Link (vless://, hysteria2://, ss://, socks5://)</label>
          <textarea class="textarea mono" rows="3" v-model="form.uri" placeholder="vless://..."></textarea>
        </div>

        <template v-else>
          <div style="display: grid; grid-template-columns: 1fr 120px; gap: 10px">
            <div class="field"><label>Address</label><input class="input" v-model="form.address" placeholder="jp.example.com" /></div>
            <div class="field"><label>Port</label><input class="input" type="number" v-model.number="form.port" /></div>
          </div>
          <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px">
            <div class="field"><label>Protocol</label>
              <select class="select" v-model="form.protocol">
                <option value="vless">VLESS</option>
                <option value="hysteria">Hysteria 2</option>
                <option value="shadowsocks">Shadowsocks</option>
                <option value="socks">SOCKS5</option>
              </select>
            </div>
            <div class="field"><label>IP Strategy</label>
              <select class="select" v-model="form.domain_strategy">
                <option value="AsIs">AsIs</option>
                <option value="UseIPv4">UseIPv4</option>
                <option value="UseIPv6">UseIPv6</option>
              </select>
            </div>
          </div>
          <div class="field" v-if="form.protocol === 'vless'"><label>UUID</label><input class="input mono" v-model="form.uuid" /></div>
          <div class="field" v-else><label>Password</label><input class="input mono" v-model="form.password" /></div>
        </template>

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

const outbounds = ref<any[]>([])
const showModal = ref(false)
const tab = ref<'managed' | 'uri' | 'manual'>('uri')
const form = ref({ tag: '', source: 'uri', country_code: '', uri: '', address: '', port: 443, protocol: 'vless', domain_strategy: 'AsIs', uuid: '', password: '' })

async function load() {
  const res = await api('/outbounds')
  outbounds.value = res.outbounds || []
}
async function save() {
  const payload = { ...form.value, source: tab.value }
  if (tab.value !== 'uri') payload.uri = ''
  await api('/outbounds', { method: 'POST', body: JSON.stringify(payload) })
  showModal.value = false
  await load()
}
async function del(id: string) {
  await api(`/outbounds/${id}`, { method: 'DELETE' })
  await load()
}
onMounted(load)
</script>
