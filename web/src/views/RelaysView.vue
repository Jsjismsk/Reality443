<template>
  <div>
    <div class="page-header">
      <div>
        <h1 class="page-title">{{ t('relays') }} · HK IX 1-to-N</h1>
        <p class="page-subtitle">One Realm front-end port → One HK IX Xray inbound → Per-user authenticated routing to independent exits.</p>
      </div>
      <button class="btn btn-primary" @click="showModal = true">+ Add IX Relay Line</button>
    </div>

    <div class="banner banner-info">{{ t('rejectInvariant') }}</div>

    <div class="table-wrap">
      <table>
        <thead><tr><th>Line</th><th>Realm Port</th><th>Auth User</th><th>Primary → Active</th><th>Failover Policy</th><th>{{ t('status') }}</th><th>{{ t('actions') }}</th></tr></thead>
        <tbody>
          <tr v-if="!relays.length"><td colspan="7" style="text-align: center; color: var(--text-muted); padding: 24px">No HK IX relay lines configured.</td></tr>
          <tr v-for="r in relays" :key="r.id">
            <td><strong>{{ r.icon }} {{ r.name }}</strong></td>
            <td><code>{{ r.realm_port }}</code></td>
            <td><code>{{ r.auth_user_email }}</code></td>
            <td><code>{{ r.primary_outbound_id.slice(0, 8) }}</code> → <code>{{ r.active_outbound_id.slice(0, 8) }}</code></td>
            <td><small>fail {{ r.failover_policy?.fail_threshold ?? 3 }} / rec {{ r.failover_policy?.recover_threshold ?? 5 }}</small></td>
            <td><span class="badge" :class="r.status === 'healthy' ? 'badge-ok' : r.status === 'failover' ? 'badge-warn' : 'badge-err'">{{ r.status }}</span></td>
            <td><button class="btn btn-sm btn-danger" @click="del(r.id)">{{ t('delete') }}</button></td>
          </tr>
        </tbody>
      </table>
    </div>

    <div v-if="showModal" class="modal-backdrop" @click.self="showModal = false">
      <div class="modal">
        <h2 class="modal-title">Add HK IX Relay Line</h2>
        <div class="field"><label>Client Display Name</label><input class="input" v-model="form.name" placeholder="🇯🇵 Japan｜IX" /></div>
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px">
          <div class="field"><label>Entry Node (HK IX)</label>
            <select class="select" v-model="form.entry_node_id">
              <option v-for="n in nodes" :key="n.id" :value="n.id">{{ n.icon }} {{ n.name }}</option>
            </select>
          </div>
          <div class="field"><label>Shared Inbound</label>
            <select class="select" v-model="form.inbound_id">
              <option v-for="i in inbounds" :key="i.id" :value="i.id">{{ i.tag }} ({{ i.network }})</option>
            </select>
          </div>
        </div>
        <div class="field"><label>Primary Landing Outbound</label>
          <select class="select" v-model="form.primary_outbound_id">
            <option v-for="o in outbounds" :key="o.id" :value="o.id">{{ o.tag }} ({{ o.country_code || o.address }})</option>
          </select>
        </div>
        <div class="field"><label>Auth User Identifier</label><input class="input mono" v-model="form.auth_user_email" placeholder="jp-user@hk (auto if blank)" /></div>
        <div style="display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 10px">
          <div class="field"><label>Fail Threshold</label><input class="input" type="number" v-model.number="form.failover_policy.fail_threshold" /></div>
          <div class="field"><label>Recover Threshold</label><input class="input" type="number" v-model.number="form.failover_policy.recover_threshold" /></div>
          <div class="field"><label>Cooldown (s)</label><input class="input" type="number" v-model.number="form.failover_policy.cooldown_seconds" /></div>
        </div>
        <label style="display: flex; align-items: center; gap: 8px; margin-bottom: 6px; font-size: 13px">
          <input type="checkbox" v-model="form.failover_policy.auto_failback" /> Auto failback when primary recovers
        </label>
        <label style="display: flex; align-items: center; gap: 8px; font-size: 13px">
          <input type="checkbox" v-model="form.failover_policy.allow_cross_country" /> Allow cross-country backup switching (default off)
        </label>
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

const relays = ref<any[]>([])
const nodes = ref<any[]>([])
const inbounds = ref<any[]>([])
const outbounds = ref<any[]>([])
const showModal = ref(false)
const form = ref({
  name: '', entry_node_id: '', inbound_id: '', primary_outbound_id: '', auth_user_email: '', realm_port: 443,
  failover_policy: { enabled: true, fail_threshold: 3, recover_threshold: 5, cooldown_seconds: 180, auto_failback: true, allow_cross_country: false },
})

async function load() {
  const [rr, nr, ir, or] = await Promise.all([api('/relays'), api('/nodes'), api('/inbounds'), api('/outbounds')])
  relays.value = rr.relays || []
  nodes.value = nr.nodes || []
  inbounds.value = ir.inbounds || []
  outbounds.value = or.outbounds || []
  if (!form.value.entry_node_id && nodes.value.length) form.value.entry_node_id = nodes.value[0].id
  if (!form.value.inbound_id && inbounds.value.length) form.value.inbound_id = inbounds.value[0].id
  if (!form.value.primary_outbound_id && outbounds.value.length) form.value.primary_outbound_id = outbounds.value[0].id
}
async function save() {
  await api('/relays', { method: 'POST', body: JSON.stringify(form.value) })
  showModal.value = false
  await load()
}
async function del(id: string) {
  await api(`/relays/${id}`, { method: 'DELETE' })
  await load()
}
onMounted(load)
</script>
