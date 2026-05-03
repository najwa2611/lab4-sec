# Lab d'Analyse Statique Android APK

## Informations Générales

| Élément | Détail |
|---------|--------|
| **Titre** | Analyse statique de UnCrackable-Level1.apk |
| **APK analysé** | UnCrackable-Level1.apk |
| **Taille APK** | 66 651 octets |
| **Hash SHA-256** | `1DA8BF57D266109F9A07C01BF7111...1F190B9D914BCD3AE3D...` |
| **Provenance** | OWASP MAS Crackmes (https://mas.owasp.org/crackmes/Android/) |
| **Outils utilisés** | JADX GUI v1.5.0, dex2jar v2.4, JD-GUI v1.6.6 |

---

## Procédure d'analyse réalisée

### Task 1 — Préparation du workspace
```bash
# Dossier créé
C:\Users\ACER\AppData\Local\Android\Sdk\platform-tools\APK-Analysis

# Vérification APK (en-tête PK valide)
# Hash SHA-256 calculé pour traçabilité
```

### Task 2 — Obtention de l'APK
- Source : OWASP MAS Crackmes
- Fichier : `UnCrackable-Level1.apk`
- Version : 1.0

### Task 3 — Analyse avec JADX GUI
- Ouverture et exploration de l'APK
- Analyse de `AndroidManifest.xml`
- Exploration du code source (`sg.vantagepoint.uncrackable1`)

### Task 4 — Recherche de chaînes sensibles
Recherches effectuées : `password`, `secret`, `key`, `token`, `http://`, `https://`, `DEBUG`, `root`, `magisk`

### Task 5 — Conversion DEX → JAR avec dex2jar
```powershell
# Extraction de classes.dex
# Conversion avec dex2jar
.\d2j-dex2jar.bat classes.dex -o app.jar
# Résultat : app.jar (5 969 octets)
```

### Task 6 — Comparaison JADX vs JD-GUI
Comparaison des deux décompilateurs sur la classe `sg.vantagepoint.uncrackable1.a`

### Task 7 — Rédaction du rapport
Documentation des vulnérabilités et remédiations

### Task 8 — Nettoyage
Organisation des fichiers dans `./results/`

---

## Mini-rapport d'analyse

### Résumé exécutif

Cette analyse statique a révélé **4 vulnérabilités potentielles** dans l'application UnCrackable-Level1. Les principales préoccupations concernent le **stockage de secrets cryptographiques en clair** dans le code et les **configurations de sécurité inadéquates**. Le niveau de risque global est évalué comme **ÉLEVÉ**.

**Actions prioritaires recommandées :**
1. Supprimer les clés et secrets codés en dur du code client
2. Désactiver `android:allowBackup="true"` dans le manifeste
3. Renforcer l'obfuscation du code (ProGuard/R8)

---

### Liste des permissions et composants exportés

#### AndroidManifest.xml

```xml
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    android:versionCode="1"
    android:versionName="1.0"
    package="owasp.mstg.uncrackable1">
    <uses-sdk
        android:minSdkVersion="19"
        android:targetSdkVersion="28"/>
    <application
        android:theme="@style/AppTheme"
        android:label="@string/app_name"
        android:icon="@mipmap/ic_launcher"
        android:allowBackup="true">
        <activity
            android:label="@string/app_name"
            android:name="sg.vantagepoint.uncrackable1.MainActivity">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>
        </activity>
    </application>
</manifest>
```

#### Permissions demandées
- Aucune permission requise (application basique)

#### Composants exportés
| Composant | Type | Exported | Intent-filter |
|-----------|------|----------|---------------|
| MainActivity | Activity | Indirectement (via intent-filter) | MAIN / LAUNCHER |

#### Configurations sensibles
| Configuration | Valeur | Risque |
|---------------|--------|--------|
| `android:allowBackup` | `true` | Moyen |
| `android:debuggable` | Non défini (false) | Faible |
| `android:usesCleartextTraffic` | Non défini (false) | Faible |

---

## Constats de sécurité documentés (4 constats)

### Constat #1 : Stockage de secrets cryptographiques dans le code

**Sévérité** : **Élevée**

**Description** :
L'application contient une clé AES et un texte chiffré codés en dur dans le code source décompilé.

**Localisation** : `sg.vantagepoint.uncrackable1.a`

```java
public static boolean a(String str) {
    // Clé AES codée en dur
    // b("8d127684cbc37c17616d806cf50473cc")
    
    // Texte chiffré Base64
    // Base64.decode("5UJiFctbmgbDoLXmpL12mkno8HT4Lv8dlat8FxR2GOc=", 0)
    
    // Le secret est comparé après déchiffrement
    return str.equals(new String(bArr));
}
```

**Impact potentiel** :
- Un attaquant peut extraire la clé et déchiffrer le secret
- Contournement complet du mécanisme d'authentification
- Exposition du mot de passe "secret" de l'application

**Remédiation recommandée** :
- Ne jamais stocker de clés cryptographiques ou de secrets dans le code client
- Utiliser un serveur d'authentification distant
- Pour les applications hors ligne, utiliser l'obfuscation avancée et le chiffrement à la volée

---

### Constat #2 : Configuration de sauvegarde activée

**Sévérité** : **Moyenne**

**Description** :
Le fichier `AndroidManifest.xml` contient `android:allowBackup="true"`, permettant à l'utilisateur (ou à une application malveillante avec accès ADB) de sauvegarder les données de l'application.

**Localisation** : `resources/AndroidManifest.xml`

```xml
<application
    android:allowBackup="true"
    ...>
```

**Impact potentiel** :
- Extraction des données sensibles via `adb backup`
- Exposition des SharedPreferences, bases de données locales
- Fuite d'informations confidentielles

**Remédiation recommandée** :
```xml
<application
    android:allowBackup="false"
    ...>
```

---

### Constat #3 : Mécanismes anti-root contournables

**Sévérité** : **Moyenne**

**Description** :
L'application implémente une détection de root et de débogage, mais ces vérifications peuvent être facilement contournées par patch binaire ou hooking.

**Localisation** : `sg.vantagepoint.uncrackable1.MainActivity.onCreate()`

```java
protected void onCreate(Bundle paramBundle) {
    if ((c.a() || c.b() || c.c()) == null) {
        a("Root detected!");
    }
    if (b.a(getApplicationContext())) {
        a("App is debuggable!");
    }
    // La vérification peut être court-circuitée
}

private void a(String paramString) {
    // Force l'arrêt si root/débogage détecté
    System.exit(0);
}
```

**Impact potentiel** :
- Un attaquant peut patcher le code pour sauter les vérifications
- Contournement par outils comme Frida, Objection
- Fausse impression de sécurité pour les développeurs

**Remédiation recommandée** :
- Renforcer les vérifications (pas seulement au onCreate)
- Utiliser SafetyNet Attestation API
- Implémenter des vérifications éparpillées dans le code
- Ajouter des checksums sur les fichiers de l'application

---

### Constat #4 : Logs de débogage potentiellement sensibles

**Sévérité** : **Faible**

**Description** :
Des logs sont utilisés dans la classe de vérification, ce qui peut révéler des informations sur le fonctionnement interne.

**Localisation** : `sg.vantagepoint.uncrackable1.a`

```java
catch (Exception e) {
    Log.d("CodeCheck", "AES error:" + e.getMessage());
}
```

**Impact potentiel** :
- Exposition du flux d'exécution via logcat
- Fuite d'informations sur les erreurs de déchiffrement
- Facilité de débogage pour un attaquant

**Remédiation recommandée** :
```java
// Désactiver les logs en production
if (BuildConfig.DEBUG) {
    Log.d("CodeCheck", "AES error:" + e.getMessage());
}
// Ou utiliser ProGuard pour supprimer les logs
```

---

## Comparaison JADX GUI vs JD-GUI

| Aspect | JADX GUI | JD-GUI |
|--------|----------|--------|
| **Navigation** | Arborescence complète APK (ressources + code) | Arborescence Java uniquement |
| **Accès ressources** | AndroidManifest, XML, assets | Uniquement le code décompilé |
| **Lisibilité code** | Excellente, bien formatée | Correcte |
| **Nombres magiques** | Résolus vers ressources (ex: `R.layout.main`) | Chiffres bruts (ex: `2130903040`) |
| **Obfuscation** | Bonne gestion des noms | Correcte |
| **Performance** | Plus lent | Plus rapide et léger |
| **Format export** | Sauvegarde complète du projet | Sauvegarde JAR uniquement |
| **Recommandation** | **Pour analyse Android** | Pour analyse Java généraliste |

**Conclusion** : JADX GUI est supérieur pour l'analyse statique d'APK Android car il comprend la structure complète (manifeste, ressources). JD-GUI reste utile comme outil complémentaire pour la décompilation Java standard.

---

## Annexes

### Outils utilisés avec versions
- **JADX GUI** : v1.5.0
- **dex2jar** : v2.4
- **JD-GUI** : v1.6.6

### Structure de l'APK analysé
```
UnCrackable-Level1.apk
├── classes.dex (5 528 octets)
├── AndroidManifest.xml
├── META-INF/
│   ├── CERT.RSA
│   └── CERT.SF
└── resources/
    ├── res/
    └── ...
```

### Sources des vulnérabilités
| CWE | Description | Constat associé |
|-----|-------------|-----------------|
| CWE-312 | Cleartext Storage of Sensitive Information | #1 |
| CWE-276 | Incorrect Default Permissions | #2 |
| CWE-778 | Insufficient Logging | #4 |

---

## Réponses aux questions:

### 1. Permissions excessives par rapport à la fonction principale ?
**Réponse** : Aucune permission demandée dans cette application. C'est sécuritaire du point de vue des permissions.

### 2. Composant exporté : comment l’exploiter ?
**Réponse** : `MainActivity` est exportée implicitement via son intent-filter. Un attaquant pourrait créer une intent malveillante pour démarrer l'activité, mais l'impact est limité car l'application ne traite pas de données externes.

### 3. URL en clair : comment la sécuriser ?
**Réponse** : Si une URL trouvée. Principe général : utiliser le chiffrement TLS, ne pas coder d'URL en dur, utiliser des variables d'environnement.

### 4. Impact de l’obfuscation sur l’analyse ?
**Réponse** : L'application utilise une obfuscation légère (classes nommées `a`, `b`, `c`). Cela complique légèrement l'analyse mais les strings et la logique restent visibles. Les classes non-obfusquées (ressources) restent intactes.

### 5. SharedPreferences vs variable mémoire ?
**Réponse** : Stocker un token dans SharedPreferences est persistant donc plus risqué (extraction via backup). En mémoire, le token disparaît à la fermeture mais peut être intercepté via debugging.

### 6. `allowBackup="true"` : risque et correction ?
**Réponse** : 
- **Risque** : Extraction des données via `adb backup`
- **Correction** : `android:allowBackup="false"`

### 7. `exported` explicite vs intent-filter sans attribut ?
**Réponse** : 
- **Exported explicite** : Clair, maîtrisé
- **Sans attribut + intent-filter** : Implicitement `exported="true"` (plus risqué si non intentionnel)
- Depuis Android 12, attribut requis explicitement

### 8. WebView.setJavaScriptEnabled(true) : évaluation ?
**Réponse** : Non présent dans cette application. Évaluation générale : risque d'injection XSS si le contenu WebView n'est pas maîtrisé. Autoriser JavaScript uniquement sur des sources de confiance.

---

## Structure finale des fichiers

```
C:\Users\ACER\AppData\Local\Android\Sdk\platform-tools\APK-Analysis/
├── UnCrackable-Level1.apk          # APK original
├── UnCrackable-Level1/             # Dossier extrait manuellement
│   └── classes.dex                 # Fichier DEX extrait
├── apk_extracted/                  # Dossier d'extraction alternative
├── dex_out/                        # Dossier pour DEX extraits
├── dex2jar/                        # Outil dex2jar installé
│   └── dex-tools-v2.4/             # Version 2.4
├── jd-gui/                         # JD-GUI installé
│   └── jd-gui.exe                  # Exécutable JD-GUI
├── app.jar                         # JAR converti (5 969 octets)
├── jadx-1.5.0.zip                  # Archive JADX
├── dex2jar.zip                     # Archive dex2jar
├── jd-gui-windows-1.6.6.zip        # Archive JD-GUI
├── results/                        # Résultats organisés
│   ├── rapport.md                  # Ce document
│   └── app.jar                     # Copie du JAR
```

---

## Comment reproduire cette analyse

Voici les commandes exactes que j ai exécuter :

### 1. Préparation (dans PowerShell)

```powershell
# Aller directement dans votre dossier de travail
cd C:\Users\ACER\AppData\Local\Android\Sdk\platform-tools\APK-Analysis

# Vérifier que vous êtes au bon endroit
pwd
```

### 2. Vérification de l'APK

```powershell
Get-FileHash -Algorithm SHA256 .\UnCrackable-Level1.apk

Get-Content -Path .\UnCrackable-Level1.apk -TotalCount 4 | Format-Hex
```

### 3. Analyse avec JADX GUI

```powershell
# Lancer JADX (version installée)
# Option A - via le dossier jadx-bin
cd .\jadx-bin\bin
java -jar ..\lib\jadx-1.5.0-all.jar

```

**Dans JADX** : `File → Open file` → sélectionner `UnCrackable-Level1.apk`

### 4. Extraction du DEX (méthode manuelle)

```powershell
# Dans : C:\Users\ACER\AppData\Local\Android\Sdk\platform-tools\APK-Analysis

# Copier l'APK en ZIP
Copy-Item ".\UnCrackable-Level1.apk" ".\UnCrackable-Level1.zip"

# Créer via PowerShell (pas besoin d'explorateur)
$shell = New-Object -ComObject Shell.Application
$zip = $shell.NameSpace((Get-Location).Path + "\UnCrackable-Level1.zip")
$destination = $shell.NameSpace((Get-Location).Path + "\UnCrackable-Level1_extracted")
$destination.CopyHere($zip.Items(), 16)

# Vérifier que classes.dex est extrait
Get-ChildItem .\UnCrackable-Level1_extracted\*.dex
```

### 5. Conversion DEX → JAR avec dex2jar

```powershell
# Aller dans le dossier dex2jar
cd C:\Users\ACER\AppData\Local\Android\Sdk\platform-tools\APK-Analysis\dex2jar\dex-tools-v2.4

# Convertir (chemins relatifs depuis cet emplacement)
.\d2j-dex2jar.bat ..\..\UnCrackable-Level1_extracted\classes.dex -o ..\..\app.jar

# Résultat : création de app.jar dans APK-Analysis
```

### 6. Analyse avec JD-GUI

```powershell
# Aller dans le dossier JD-GUI
cd C:\Users\ACER\AppData\Local\Android\Sdk\platform-tools\APK-Analysis\jd-gui

# Lancer JD-GUI
.\jd-gui.exe

```

**Dans JD-GUI** : `File → Open File` → sélectionner `C:\Users\ACER\AppData\Local\Android\Sdk\platform-tools\APK-Analysis\app.jar`

---

## Récapitulatif des commandes essentielles

| Étape | Commande | Emplacement d'exécution |
|-------|----------|------------------------|
| **Aller au dossier** | `cd C:\Users\ACER\AppData\Local\Android\Sdk\platform-tools\APK-Analysis` | PowerShell |
| **Hash APK** | `Get-FileHash -Algorithm SHA256 .\UnCrackable-Level1.apk` | APK-Analysis |
| **Lancer JADX** | `cd .\jadx-bin\bin; java -jar ..\lib\jadx-1.5.0-all.jar` | APK-Analysis |
| **Extraire DEX** | Copier APK → ZIP → extraire | PowerShell ou Explorer |
| **Convertir JAR** | `cd .\dex2jar\dex-tools-v2.4; .\d2j-dex2jar.bat ..\..\classes.dex -o ..\..\app.jar` | dex-tools-v2.4 |
| **Lancer JD-GUI** | `cd .\jd-gui; .\jd-gui.exe` | APK-Analysis |

---

**Note importante** : Si certaines commandes échouent, vérifiez que vous êtes dans le bon dossier avec `pwd` et que tous les sous-dossiers existent avec `Get-ChildItem`.
```
