<template>
  <div>
    <div class="page-header"><h1 class="page-title">{{ t('security') }}</h1></div>
    <div class="grid-cards">
      <div class="card"><div class="stat-label">Firewall Table</div><div class="stat-value" style="font-size: 20px"><code>{{ info.firewall_table }}</code></div></div>
      <div class="card"><div class="stat-label">Fail2ban Jail</div><div class="stat-value" style="font-size: 20px"><code>{{ info.fail2ban_jail }}</code></div></div>
      <div class="card"><div class="stat-label">Stealth Mode</div><div class="stat-value" style="font-size: 20px">{{ info.stealth_mode ? 'Enabled' : 'Disabled' }}</div></div>
    </div>
    <div class="card">
      <div class="field"><label>Controller Root CA SHA-256 Fingerprint</label><input class="input mono" :value="info.ca_fingerprint" readonly /></div>
      <div class="field"><label>Panel Access IP Allowlist (CIDRs, comma-separated)</label><input class="input mono" v-model="allowIPs" placeholder="Leave blank for any IP" /></div>
      <button class="btn btn-primary" @click="save">{{ t('save') }}</button>
    </div>
  </div>
</template>
<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api } from '../api/client'
import { t } from '../i18n/messages'
const info = ref<any>({})
const allowIPs = ref('')
async function load() { info.value = await api('/security'); allowIPs.value = info.value.panel_allow_ips || '' }
async function save() { await api('/security', { method: 'POST', body: JSON.stringify({ panel_allow_ips: allowIPs.value }) }); await load() }
onMounted(load)
</script>
