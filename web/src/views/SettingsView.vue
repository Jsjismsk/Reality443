<template>
  <div>
    <div class="page-header"><h1 class="page-title">{{ t('settings') }}</h1></div>
    <div class="split-pane">
      <div class="card">
        <div style="font-weight: 600; margin-bottom: 12px">System Preferences</div>
        <div class="field"><label>Secret Panel Path</label><input class="input mono" :value="cfg.panel_path" readonly /></div>
        <div class="field"><label>Panel Title</label><input class="input" v-model="cfg.panel_title" /></div>
        <div class="field"><label>Default Language</label>
          <select class="select" v-model="cfg.language">
            <option value="en">English</option>
            <option value="zh">简体中文</option>
            <option value="ru">Русский</option>
          </select>
        </div>
        <button class="btn btn-primary" @click="save">{{ t('save') }}</button>
        <span v-if="msg" style="margin-left: 10px; font-size: 13px; color: var(--ok)">{{ msg }}</span>
      </div>

      <div class="card">
        <div style="font-weight: 600; margin-bottom: 12px">Two-Factor Authentication (TOTP)</div>
        <p style="font-size: 13px; color: var(--text-muted)">Status: <strong>{{ state.user?.totp_enabled ? 'Enabled' : 'Disabled' }}</strong></p>
        <div v-if="!state.user?.totp_enabled">
          <button class="btn" @click="start2FA">Generate TOTP Secret</button>
          <div v-if="totpSecret" style="margin-top: 12px">
            <div class="field"><label>Secret</label><input class="input mono" :value="totpSecret" readonly /></div>
            <div class="field"><label>OTPAuth URI</label><input class="input mono" :value="totpURI" readonly /></div>
            <div class="field"><label>Verify 6-digit Code</label><input class="input" v-model="totpCode" placeholder="123456" /></div>
            <button class="btn btn-primary" @click="confirm2FA">Enable 2FA</button>
          </div>
        </div>
        <button v-else class="btn btn-danger" @click="disable2FA">Disable 2FA</button>
      </div>
    </div>

    <div class="card" style="margin-top: 14px">
      <div style="font-weight: 600; margin-bottom: 10px">Encrypted Backup (AES-256-GCM + Argon2id)</div>
      <div style="display: flex; gap: 10px; align-items: center; flex-wrap: wrap">
        <input class="input" type="password" style="max-width: 300px" v-model="backupPass" placeholder="Passphrase (min 8 chars)" />
        <button class="btn btn-primary" @click="exportBackup">Download Encrypted Backup</button>
      </div>
    </div>
  </div>
</template>
<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api, state } from '../api/client'
import { t } from '../i18n/messages'
const cfg = ref<any>({})
const msg = ref('')
const totpSecret = ref('')
const totpURI = ref('')
const totpCode = ref('')
const backupPass = ref('')

async function load() { cfg.value = await api('/settings') }
async function save() {
  await api('/settings', { method: 'PUT', body: JSON.stringify({ panel_title: cfg.value.panel_title, language: cfg.value.language }) })
  msg.value = 'Saved'
}
async function start2FA() {
  const res = await api('/auth/2fa/setup', { method: 'POST' })
  totpSecret.value = res.secret
  totpURI.value = res.uri
}
async function confirm2FA() {
  await api('/auth/2fa/verify', { method: 'POST', body: JSON.stringify({ code: totpCode.value }) })
  if (state.user) state.user.totp_enabled = true
  totpSecret.value = ''
}
async function disable2FA() {
  await api('/auth/2fa/disable', { method: 'POST' })
  if (state.user) state.user.totp_enabled = false
}
async function exportBackup() {
  const resp = await fetch('/api/v1/backup/export', {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ passphrase: backupPass.value }),
  })
  if (!resp.ok) return
  const blob = await resp.blob()
  const a = document.createElement('a')
  a.href = URL.createObjectURL(blob)
  a.download = 'r4-backup.enc'
  a.click()
}
onMounted(load)
</script>
