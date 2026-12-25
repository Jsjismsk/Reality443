<template>
  <div>
    <div class="page-header">
      <div>
        <h1 class="page-title">{{ t('nodes') }}</h1>
        <p class="page-subtitle">Permanent Node IDs preserve routing, relay, and subscription links even after renaming.</p>
      </div>
      <div class="row-actions">
        <button class="btn" @click="load">{{ t('refresh') }}</button>
        <button v-if="canEdit" class="btn btn-primary" @click="openAdd">+ {{ t('addNode') }}</button>
      </div>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Node</th>
            <th>{{ t('role') }}</th>
            <th>Mode</th>
            <th>CPU</th>
            <th>Memory</th>
            <th>{{ t('latency') }}</th>
            <th>{{ t('status') }}</th>
            <th>{{ t('actions') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-if="!nodes.length">
            <td colspan="8" style="text-align: center; color: var(--text-muted); padding: 28px">
              No nodes registered yet. Add an Agent using its registration block.
            </td>
          </tr>
          <tr v-for="n in nodes" :key="n.id">
            <td>
              <div style="font-weight: 600">{{ n.icon }} {{ n.name }}</div>
              <div style="font-size: 11.5px; color: var(--text-muted)">
                <code>{{ n.id }}</code> · {{ n.ipv4 || n.endpoint || '—' }}
              </div>
            </td>
            <td><span class="badge badge-accent">{{ n.role }}</span></td>
            <td><span class="badge badge-muted">{{ n.reverse_connected ? 'reverse' : n.mode }}</span></td>
            <td>{{ n.metrics?.cpu_percent != null ? n.metrics.cpu_percent.toFixed(1) + '%' : '—' }}</td>
            <td>{{ n.metrics?.mem_percent != null ? n.metrics.mem_percent.toFixed(1) + '%' : '—' }}</td>
            <td>{{ n.latency_ms ? n.latency_ms.toFixed(1) + ' ms' : '—' }}</td>
            <td>
              <span class="badge" :class="n.status === 'online' ? 'badge-ok' : 'badge-err'">
                <span class="dot" :class="n.status === 'online' ? '' : 'err'"></span>
                {{ n.status }}
              </span>
            </td>
            <td>
              <div class="row-actions">
                <button class="btn btn-sm" @click="inspect(n)">Detail</button>
                <button v-if="canEdit" class="btn btn-sm" @click="pushConfig(n.id)">Push Xray</button>
                <button v-if="canEdit" class="btn btn-sm btn-danger" @click="unbind(n.id)">Unbind</button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <!-- Add Remote Node Modal -->
    <div v-if="showAdd" class="modal-backdrop" @click.self="showAdd = false">
      <div class="modal">
        <h2 class="modal-title">{{ t('addNode') }}</h2>
        <div v-if="formError" class="banner banner-err">{{ formError }}</div>
        <div v-if="testResult" class="banner banner-info">{{ testResult }}</div>
        <div class="field">
          <label>Node Name</label>
          <input class="input" v-model="form.name" placeholder="US San Jose" />
        </div>
        <div style="display: grid; grid-template-columns: 80px 1fr 1fr; gap: 10px">
          <div class="field">
            <label>Icon</label>
            <input class="input" v-model="form.icon" />
          </div>
          <div class="field">
            <label>Country</label>
            <input class="input" v-model="form.country_code" placeholder="US / HK / JP / SG" />
          </div>
          <div class="field">
            <label>{{ t('role') }}</label>
            <select class="select" v-model="form.role">
              <option value="gateway">Gateway (HK IX)</option>
              <option value="agent">Landing Agent</option>
              <option value="relay">Relay (Realm)</option>
              <option value="standalone">Standalone</option>
            </select>
          </div>
        </div>
        <div class="field">
          <label>{{ t('pastePairing') }}</label>
          <textarea class="textarea mono" rows="7" v-model="form.pairing_text" placeholder="Paste R4 Agent Registration block from r4 terminal..."></textarea>
        </div>
        <div class="field">
          <label>Controller IP Allowlist (optional CIDR)</label>
          <input class="input" v-model="form.allow_ips" placeholder="e.g. 203.0.113.1/32" />
        </div>
        <div class="modal-actions">
          <button class="btn" @click="showAdd = false">{{ t('cancel') }}</button>
          <button class="btn" @click="testPairing">{{ t('testConnection') }}</button>
          <button class="btn btn-primary" @click="saveNode">{{ t('addNode') }}</button>
        </div>
      </div>
    </div>

    <!-- Node Detail Modal -->
    <div v-if="selected" class="modal-backdrop" @click.self="selected = null">
      <div class="modal modal-lg">
        <h2 class="modal-title">{{ selected.icon }} {{ selected.name }}</h2>
        <div class="grid-cards" style="grid-template-columns: repeat(auto-fit, minmax(150px, 1fr))">
          <div class="card"><div class="stat-label">Node ID</div><code>{{ selected.id }}</code></div>
          <div class="card"><div class="stat-label">OS / Kernel</div><div>{{ selected.os_version || '—' }}<br /><small>{{ selected.kernel_version }}</small></div></div>
          <div class="card"><div class="stat-label">IPv4 / IPv6</div><div>{{ selected.ipv4 || '—' }}<br /><small>{{ selected.ipv6 }}</small></div></div>
          <div class="card"><div class="stat-label">Agent</div><div>v{{ selected.agent_version || '—' }}</div></div>
        </div>
        <div class="row-actions" style="margin-bottom: 14px">
          <button class="btn btn-sm" @click="restartSvc(selected.id, 'r443-xray')">Restart Xray</button>
          <button class="btn btn-sm" @click="restartSvc(selected.id, 'r443-caddy')">Restart Caddy</button>
          <button class="btn btn-sm" @click="restartSvc(selected.id, 'r4-relay')">Restart Realm</button>
          <button class="btn btn-sm" @click="loadLogs(selected.id)">View Sanitized Logs</button>
          <button class="btn btn-sm" @click="tuneNode(selected.id, 'fq')">Tune BBR+fq</button>
        </div>
        <pre v-if="nodeLogs" style="background: var(--bg); padding: 12px; border-radius: 8px; overflow-x: auto; max-height: 240px; font-size: 12px; border: 1px solid var(--border)">{{ nodeLogs }}</pre>
        <div class="modal-actions">
          <button class="btn" @click="selected = null">Close</button>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { api, state } from '../api/client'
import { t } from '../i18n/messages'

const nodes = ref<any[]>([])
const showAdd = ref(false)
const selected = ref<any>(null)
const nodeLogs = ref('')
const formError = ref('')
const testResult = ref('')
const canEdit = computed(() => state.user?.role === 'admin' || state.user?.role === 'operator')

const form = ref({ name: '', icon: '🇺🇸', country_code: 'US', role: 'agent', pairing_text: '', allow_ips: '' })

async function load() {
  const res = await api('/nodes')
  nodes.value = res.nodes || []
}

function openAdd() {
  formError.value = ''
  testResult.value = ''
  showAdd.value = true
}

async function testPairing() {
  formError.value = ''
  testResult.value = ''
  try {
    const r = await api('/nodes/test-pairing', { method: 'POST', body: JSON.stringify({ pairing_text: form.value.pairing_text }) })
    testResult.value = `Valid registration block: ${r.node_id} (${r.endpoint}:${r.port}, SHA-256 ${r.fingerprint.slice(0, 17)}...)`
  } catch (e: any) {
    formError.value = e.message
  }
}

async function saveNode() {
  formError.value = ''
  try {
    await api('/nodes', { method: 'POST', body: JSON.stringify(form.value) })
    showAdd.value = false
    await load()
  } catch (e: any) {
    formError.value = e.message
  }
}

function inspect(n: any) {
  selected.value = n
  nodeLogs.value = ''
}

async function restartSvc(id: string, service: string) {
  await api(`/nodes/${id}/restart-service`, { method: 'POST', body: JSON.stringify({ service, action: 'restart' }) })
  await load()
}

async function loadLogs(id: string) {
  const res = await api(`/nodes/${id}/logs?service=r443-xray`)
  nodeLogs.value = (res.data?.lines || []).join('\n') || res.data?.note || 'No log lines.'
}

async function tuneNode(id: string, profile: string) {
  await api(`/nodes/${id}/tune`, { method: 'POST', body: JSON.stringify({ profile }) })
}

async function pushConfig(id: string) {
  await api(`/nodes/${id}/push-config`, { method: 'POST' })
}

async function unbind(id: string) {
  if (!confirm('Unbind this node?')) return
  await api(`/nodes/${id}/unbind`, { method: 'POST' })
  await load()
}

onMounted(load)
</script>
