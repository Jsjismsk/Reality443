import { createApp } from 'vue'
import App from './App.vue'
import { router } from './router'
import './styles/theme.css'

const savedTheme = localStorage.getItem('r4_theme') || 'dark'
document.documentElement.setAttribute('data-theme', savedTheme)

createApp(App).use(router).mount('#app')
