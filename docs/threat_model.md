# Modèle de Menace (Threat Model) — Ransomware Behavior Detection

Ce document détaille le modèle de menace pris pour hypothèse dans le projet, les indicateurs comportementaux analysés, les sources majeures de faux positifs, les techniques d'évasion constituant les limites du système, et les garde-fous de sécurité appliqués.

---

## 1. Contexte de Menace : La Dynamique du Ransomware

Un ransomware moderne opérant sur une machine hôte suit généralement une chaîne d'attaque (Cyber Kill Chain) dont la phase terminale implique l'accès aux données utilisateur et leur prise d'otage :
1. **Énumération locale** : Découverte récursive des volumes, répertoires utilisateur (`Documents`, `Desktop`, lecteurs réseau).
2. **Altération massive (Chiffrement / Destruction)** : Lecture du contenu en clair, chiffrement par clé symétrique (ex: AES-256), puis écriture des données chiffrées.
3. **Renommage ou substitution** : Remplacement de l'extension d'origine (`.pdf`, `.docx`) par une extension spécifique (`.locked`, `.crypto`, `.wnry`) ou ajout d'un suffixe aléatoire.
4. **Suppression des traces et sauvegardes** : Tentative d'invalidation des clichés instantanés de volume (VSS) ou suppression de fichiers journaux.

---

## 2. Indicateurs Comportementaux Analysés

Plutôt que d'attendre un hachage connu, le prototype s'appuie sur 7 indicateurs statistiques agrégés par fenêtre temporelle de 10 secondes :

| Indicateur | Définition technique | Comportement suspect attendu |
| :--- | :--- | :--- |
| `files_modified` | Nombre distinct de fichiers touchés pendant la fenêtre | Pic inhabituel par rapport au comportement d'un utilisateur humain |
| `write_count` | Volume cumulé des opérations d'écriture | Débit I/O continu et très élevé sur de nombreux fichiers distincts |
| `extension_change_count` | Nombre d'événements où `extension_before != extension_after` | Renommage systématique des fichiers chiffrés |
| `unique_extensions` | Nombre d'extensions cibles distinctes touchées | Balayage horizontal de multiples formats de documents |
| `write_rate` | Taux d'écritures par seconde (`write_count / window_seconds`) | Vélocité machine non atteignable manuellement |
| `ext_change_ratio` | Ratio `extension_change_count / files_modified` | Proche de 1.0 lors d'un chiffrement avec renommage systématique |
| `files_modified_delta` | Accélération : différence de fichiers modifiés vs fenêtre $t-1$ | Brusque rupture de dynamique temporelle |

---

## 3. Analyse des Risques de Faux Positifs

Un enjeu fondamental en cybersécurité défensive réside dans la distinction entre un comportement malveillant et des opérations intensives légitimes :

| Scénario légitime | Indicateurs similaires à un ransomware | Différenciateurs comportementaux clés |
| :--- | :--- | :--- |
| **Agent de sauvegarde (Backup)** | Débit d'écriture élevé, balayage de nombreux dossiers | Aucun changement d'extension (`ext_change_ratio = 0`), lectures prédominantes, écriture vers une archive unique |
| **Compression d'archives (ZIP, TAR, 7z)** | Création d'une archive, lecture intensive de documents | Pas de renommage individuel des fichiers sources, suppression éventuelle groupée mais sans extension `.locked` |
| **Compilation de code (GCC, IDE, NPM)** | Création/suppression rapide de centaines de fichiers temporaires (`.o`, `.tmp`) | Extensions limitées au répertoire de build, pas de chiffrement de documents bureautiques (`.docx`, `.xlsx`) |
| **Conversion multimédia par lots** | Modification d'extensions (ex: `.png` vers `.jpg`, `.wav` vers `.mp3`) | Extensions connues et prévisibles, rythme stable, absence d'extensions inconnues ou aléatoires |
| **Synchronisation Cloud (Nextcloud, OneDrive)** | Mises à jour d'arborescences entières | Événements étalés dans le temps, corrélation avec des processus système identifiés |

---

## 4. Techniques d'Évasion et Limites Reconnues du Modèle

Le modèle défensif présente des limites documentées face à des techniques d'évasion avancées :

1. **Attaque à bas bruit ("Low & Slow")** :
   - *Technique* : Le ransomware chiffre un fichier toutes les 30 à 60 secondes pour maintenir les métriques sous les seuils d'alerte des fenêtres de 10 secondes.
   - *Contre-mesure future* : Intégrer des fenêtres glissantes à multi-échelles temporelles (10s, 60s, 300s).
2. **Chiffrement "In-Place" sans renommage** :
   - *Technique* : L'attaquant chiffre le contenu directement dans le fichier sans modifier son extension d'origine (`ext_change_ratio == 0`).
   - *Contre-mesure future* : Analyse de l'entropie de Shannon sur le contenu écrit (hors périmètre de l'Étape 1).
3. **Usurpation d'identité de processus (Process Hollowing / Injection)** :
   - *Technique* : Exécuter le code malveillant sous le nom d'un processus de confiance (`explorer.exe`, `svchost.exe`).
   - *Posture du projet* : Les modèles n'utilisent **pas** `process_name` comme feature pour éviter les biais, mais analysent uniquement les métriques d'activité.
4. **Chiffrement intermittent (Intermittent Encryption)** :
   - *Technique* : Ne chiffrer qu'un bloc sur deux (ex: LockBit 3.0), divisant par deux le `write_count`.

---

## 5. Mesures et Règles de Sécurité Appliquées

Pour garantir une intégrité totale et un environnement pédagogique sécurisé :
- **Absence de charge active** : Aucun échantillon binaire de ransomware n'est importé, manipulé ou hébergé dans ce dépôt.
- **Simulation sur enregistrements uniquement** : Toutes les activités malveillantes simulées sont produites par génération probabiliste d'événements texte.
- **Principe du moindre privilège & Lecture seule** : Le moteur d'analyse n'exige aucun droit administrateur (`root` ou `Administrateur`) et n'écrit que dans son propre répertoire de résultats (`reports/`, `models/`, `data/`).
