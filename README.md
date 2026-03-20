# 🛡️ SecureAudit Pro — Multi-Audit Edition

**Plateforme IA de Multi-Audit de Sécurité pour le Secteur Bancaire**

Application complète d'audit de code avec analyse IA, support multi-types d'audit par projet, gestion des consultants, et export de rapports PDF.

## ✨ Fonctionnalités

### 🔍 Multi-Audit par Projet
- **8 types d'audit** sélectionnables simultanément sur le même code :
  - 🛡️ Sécurité Code (injections, XSS, CSRF, auth)
  - 🔒 RGPD / GDPR (conformité données personnelles)
  - ⚔️ Pentest Applicatif (intrusion, escalade)
  - ✨ Qualité de Code (SOLID, dette technique)
  - 🏴 OWASP Top 10 (référentiel 2021)
  - 🔌 Sécurité API (OAuth, JWT, rate limiting)
  - ☁️ Infrastructure as Code (Docker, K8s, Terraform)
  - 🔑 Audit Cryptographique (TLS, hashing, clés)

### 🤖 Analyse IA
- Analyse par **Claude Sonnet 4** avec prompts spécialisés par type
- Lancement **individuel** ou **séquentiel** de tous les audits
- Score de risque, findings classés par sévérité, recommandations, corrections
- Références CWE/OWASP/CVE

### 📊 Résultats
- **Onglets par type d'audit** avec résultats indépendants
- **Synthèse globale** agrégée (score moyen, total issues)
- Findings détaillés : sévérité, impact, recommandation, code fix, références

### 📄 Import & Export
- Import de code par **collage** ou **upload de fichier**
- Export **rapport HTML/PDF combiné** avec tous les audits du projet

### 👥 Administration
- Gestion des utilisateurs (Admin / Consultant)
- Dashboard avec statistiques globales
- Répartition par type d'audit

## 🚀 Installation

```bash
git clone https://github.com/votre-username/secureaudit-pro.git
cd secureaudit-pro
npm install
npm run dev
```

## 🔐 Accès par défaut

| Rôle | Identifiant | Mot de passe |
|------|-------------|-------------|
| Admin | `admin` | `1317` |
| Consultant | `ghazi` | `1317` |

## 🛠 Stack Technique

- **Frontend** : React 18 + Vite
- **IA** : Claude API (Sonnet 4)
- **Persistance** : localStorage (déploiement) / window.storage (artefact Claude)
- **Déploiement** : GitHub + Netlify

## 📦 Déploiement Netlify

1. Connecter le repo GitHub à Netlify
2. **Build command** : `npm run build`
3. **Publish directory** : `dist`
4. **⚠️ IMPORTANT — Clé API Claude** :
   - Aller dans **Site settings > Environment variables**
   - Ajouter : `ANTHROPIC_API_KEY` = votre clé API Anthropic
   - Sans cette clé, l'analyse IA retournera une erreur

La Netlify Function `claude-proxy` fait le relai entre le frontend et l'API Anthropic (nécessaire pour contourner les restrictions CORS).
4. **⚠️ IMPORTANT** — Ajouter la variable d'environnement :
   - Aller dans **Site settings → Environment variables**
   - Ajouter : `ANTHROPIC_API_KEY` = `sk-ant-...` (votre clé API Anthropic)
5. Redéployer le site

L'appel à l'API Claude passe par une **Netlify Function** (`/.netlify/functions/claude-proxy`) qui garde la clé API côté serveur — jamais exposée dans le navigateur.

## 🏗 Structure

```
secureaudit-pro/
├── index.html
├── package.json
├── vite.config.js
├── netlify.toml
├── public/_redirects
├── netlify/functions/
│   └── claude-proxy.mjs    # Proxy API Claude (serverless)
└── src/
    ├── main.jsx
    └── App.jsx
```

---

> 🛡️ **SecureAudit Pro** — Auditez votre code, sécurisez votre banque.
