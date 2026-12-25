<template>
  <div>
    <div class="page-header">
      <div><h1 class="page-title">{{ t('certificates') }}</h1><p class="page-subtitle">ACME TLS certificate status and expiry reminders.</p></div>
      <button class="btn btn-primary" @click="showModal = true">+ Track Domain</button>
    </div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Domain</th><th>Issuer</th><th>Expires</th><th>Auto Renew</th><th>{{ t('status') }}</th></tr></thead>
        <tbody>
          <tr v-if="!certs.length"><td colspan="5" style="text-align: center; color: var(--text-muted); padding: 24px">No tracked certificates.</td></tr>
          <tr v-for="c in certs" :key="c.id">
            <td><strong>{{ c.domain }}</strong></td>
            <td>{{ c.issuer }}</td>
            <td>{{ c.expires_at.slice(0, 10) }}</td>
            <td>{{ c.auto_renew ? 'Yes' : 'No' }}</td>
            <td><span class="badge badge-ok">{{ c.status }}</span></td>
          </tr>
        </tbody>
      </table>
    </div>
    <div v-if="showModal" class="modal-backdrop" @click.self="showModal = false">
      <div class="modal">
        <h2 class="modal-title">Track Certificate</h2>
        <div class="field"><label>Domain</label><input class="input" v-model="domain" placeholder="hk.example.com" /></div>
        <div class="modal-actions"><button class="btn" @click="showModal = false">{{ t('cancel') }}</button><button class="btn btn-primary" @click="add">{{ t('save') }}</button></div>
      </div>
    </div>
  </div>
</template>
<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api } from '../api/client'
import { t } from '../i18n/messages'
const certs = ref<any[]>([])
const showModal = ref(false)
const domain = ref('')
async function load() { certs.value = (await api('/certificates')).certificates || [] }
async function add() { await api('/certificates', { method: 'POST', body: JSON.stringify({ domain: domain.value }) }); showModal.value = false; await load() }
onMounted(load)
</script>
