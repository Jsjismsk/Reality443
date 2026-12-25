<template>
  <div style="min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px">
    <div class="card" style="width: 100%; max-width: 400px; box-shadow: var(--shadow)">
      <div class="brand" style="margin-bottom: 6px; font-size: 18px">
        <span class="brand-badge">R4</span>
        <span>R4 Console v2.0</span>
      </div>
      <p class="page-subtitle" style="margin-bottom: 20px">Controller · Distributed Proxy Management</p>

      <div v-if="error" class="banner banner-err">{{ error }}</div>
      <form @submit.prevent="submit">
        <div class="field">
          <label>{{ t('username') }}</label>
          <input class="input" v-model="username" autocomplete="username" required />
        </div>
        <div class="field">
          <label>{{ t('password') }}</label>
          <input class="input" type="password" v-model="password" autocomplete="current-password" required />
        </div>
        <div class="field" v-if="show2FA">
          <label>{{ t('totp') }}</label>
          <input class="input" v-model="totp" placeholder="123456" inputmode="numeric" />
        </div>
        <button class="btn btn-primary" style="width: 100%; margin-top: 6px" :disabled="loading">
          {{ loading ? '...' : t('login') }}
        </button>
      </form>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, connectWS, state } from '../api/client'
import { t } from '../i18n/messages'

const router = useRouter()
const username = ref('admin')
const password = ref('')
const totp = ref('')
const show2FA = ref(false)
const error = ref('')
const loading = ref(false)

async function submit() {
  error.value = ''
  loading.value = true
  try {
    const res = await api<{ user: any }>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username: username.value, password: password.value, totp_code: totp.value }),
    })
    state.user = res.user
    connectWS()
    router.push('/')
  } catch (e: any) {
    error.value = e.message || 'Sign in failed'
    if (String(error.value).toLowerCase().includes('2fa')) show2FA.value = true
  } finally {
    loading.value = false
  }
}
</script>
