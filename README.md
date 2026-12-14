# Chronique de confiance · team-data

## Démarrage local

Charger les images du kit hors ligne selon son guide. Renseigner les variables de `.env.example` dans un fichier `.env` local, avec les secrets distincts et aléatoires fournis pour le déploiement. Ne jamais déployer les valeurs par défaut. Utiliser une clé maître et une clé HMAC stables pendant toute la durée de vie des volumes. Configurer l'empreinte SHA-256 de la clé publique DER du générateur.

```sh
docker compose build --pull=false
docker compose up -d --pull never
docker compose ps
curl http://localhost:19443/health
curl http://localhost:19443/storage/status
docker compose down
```

Le dernier appel arrête les services et conserve les volumes. Grafana écoute sur http://localhost:19300 par défaut. Pour tester un démarrage vierge, utiliser un autre nom de projet Compose et des ports libres.

## Architecture

FastAPI lit le JSON original et vérifie sa structure, la preuve de travail calculée sur une seconde, le hash, l'empreinte, la signature, la fraîcheur et le rejeu. Les dates de création sont en UTC. Une transaction PostgreSQL sérialise la tête de chaîne par verrou consultatif. Les événements passent par COPY. La même transaction écrit les clés, la garde et l'archive nettoyée dans hk_archive. La réponse 202 suit le commit. Les refus laissent une preuve minimale.

Trois tâches indépendantes copient les octets vers les nœuds MinIO. Les nœuds froids conservent aussi les manifestes sous verrou COMPLIANCE. Les versions copiées y sont relues. Le corps transitoire est libéré après les trois confirmations. Après redémarrage, les entrées sans confirmation sont reprises. La migration 002 est idempotente et s'applique aussi aux volumes existants.

Le vérificateur compare N1 au hash du manifeste en base. Une altération déclenche un incident, puis une restauration depuis une version N2 vérifiée. Les chaînes de garde et d'audit sont recalculées dans l'ordre des séquences. L'audit couvre la date UTC, l'action, le rôle, les références pseudonymisées, le résultat et les détails en JSON canonique, précédés du hash précédent.

## Données et accès

Les adresses, l'acteur et le sujet sont indexés par HMAC tronqué. Leur version lisible est chiffrée avec AES-256-GCM et une clé aléatoire par sujet. Le lot et la position authentifient le chiffrement. La clé maître dérivée par SHA-256 protège les clés de données. Détruire la clé enveloppée empêche le déchiffrement applicatif et sa recréation. Les sauvegardes antérieures et anciens journaux physiques PostgreSQL doivent être protégés séparément.

Le texte libre est écarté. Les indicateurs de mots de passe, jetons, cookies et clés deviennent des marqueurs comptés. Les actions reconnues comme sensibles sont masquées. Les métadonnées techniques de source doivent rester exemptes de données personnelles. Le dossier et la justification sont pseudonymisés dans l'audit.

La recherche exige le rôle investigator, un dossier et une justification de 20 à 300 caractères. Elle renvoie une preuve par défaut. Pour plusieurs preuves, utiliser limit et page avec un maximum de 100 par page et de 500 positions par requête de recherche. Les deux approbations sont nécessaires pour les champs déchiffrés. Le journal accepte les filtres action et case_id. L'effacement exige aussi le jeton jury. Les journaux d'accès Uvicorn sont désactivés.

## Limites mesurables

Un seul processus assure la fenêtre PoW. La recherche dépend de la rétention Hot de 24 h. Les preuves historiques restent archivées. La surveillance périodique traite au plus 64 objets par passage. Les délais peuvent augmenter sous charge. Une coupure après écriture distante et avant confirmation peut créer une version supplémentaire. La limite de pagination ne constitue pas un quota global par enquêteur. Les mesures et points non vérifiés figurent dans PREUVES.md.

## Assistance et licences

Développement et tests assistés par OpenAI Codex. Socle, contrats, vecteurs et bibliothèque hklib du kit HK2026 conservés sous leurs conditions d'origine. Dépendances du kit uniquement, dont FastAPI et Pydantic (MIT), psycopg (LGPL), MinIO et prometheus-client (Apache 2.0), cryptography (Apache 2.0 ou BSD) et urllib3 (MIT). Aucune installation réseau.

## Reproduire les essais et contrôler la remise

Les scripts de recette, les prérequis et les résultats sont détaillés dans PREUVES.md. Les nouveaux tests utilisent le générateur voisin et un environnement Python de test indépendant. Le projet ne livre aucune clé privée. Avant toute remise, contrôler le SHA-256 du ZIP entier contre le fichier .sha256 créé par remettre.py et communiquer son contenu séparément. La clé DEV déterministe sert exclusivement aux essais locaux.

Les rejets décidés avant la vérification du rejeu peuvent écrire leurs preuves sans attendre la tête de garde. Le tableau canonique signé est reconstruit depuis les événements originaux encodés une seule fois. Leur digest alimente la vérification ECDSA avec Prehashed. La sérialisation des archives nettoyées repose sur pydantic-core, déjà livré avec Pydantic. Les caches de pseudonymes et les objets de chiffrement sont locaux à un seul lot.

Pour repartir de zéro sans effacer le travail, choisir un nom de projet Compose inédit avec -p, deux ports libres et une configuration de test. Lancer les services avec --pull never après la construction, contrôler /health et arrêter cette même pile avec docker compose -p NOM down. Ne jamais réutiliser les volumes réels pour les tests de corruption et d’effacement.

## Profil Docker Desktop et vérification de la supervision

Le démarrage standard reste celui du kit sous Linux. Sous Docker Desktop avec le magasin containerd et le namespace moby, cAdvisor 0.49.1 tente de trouver le fichier mount-id du pilote overlayfs et ignore des conteneurs. Sur ce poste, utiliser la surcharge suivante pour une pile dédiée avec des ports libres. Les fichiers du jury restent inchangés.

```powershell
$env:HK_PUBLIC_PORT = '29443'
$env:HK_GRAFANA_PORT = '29300'
docker compose -p hk2026-retest26 -f docker-compose.yml -f compose.desktop.yml up -d --pull never --no-build
Invoke-RestMethod http://localhost:29443/health
```

Ce profil fait lire les cgroups du namespace moby par cAdvisor. Les variables HK_OBS_SERVICE et HK_OBS_PROJECT sont attribuées par Compose. Prometheus utilise ces métadonnées pour identifier les séries. Le collecteur réseau api-netdev utilise l’image node-exporter du kit dans le namespace réseau de l’API, lit les octets reçus par interface et exclut la boucle locale. La règle desktop-netdev conserve le job, la source et l’interface dans les mesures de réception. Le collecteur partage le budget du node-exporter initial et ne publie aucun port supplémentaire. Utiliser une seule pile avec ce profil à la fois sur le même moteur. Sur le profil standard, la collecte reste assurée par cAdvisor.

Le compteur des refus de la base unique perd ses trois étiquettes de cible à la collecte pour pouvoir être comparé par PromQL à la somme sans étiquette des refus HTTP. La valeur PostgreSQL est inchangée. Les compteurs de processus repartent à zéro au redémarrage de l’API. Un écart avec la base persistante peut donc apparaître après une reprise.

## Exercice à réaliser par chaque membre

1. Choisir un nom de projet Compose inédit et deux ports libres. Les noms des projets de démonstration commencent par hk2026- pour correspondre au filtre des panneaux de ressources.
2. Régler HK_PUBLIC_PORT et HK_GRAFANA_PORT dans la session PowerShell. Construire avec docker compose build --pull=false api, puis lancer docker compose -p NOM up -d --no-build --pull never.
3. Vérifier docker compose -p NOM ps -a, la sortie de storage-init avec code 0, puis /health. Retrouver les trois nœuds et la base dans la réponse.
4. Arrêter cette pile avec docker compose -p NOM down. Refaire le démarrage sous un autre nom donne des volumes vierges. Ne jamais supprimer les volumes de travail pendant cet exercice.
5. Chaque participant doit pouvoir expliquer le rejeu, la vérification du hash, le verrou WORM et la destruction de la clé. Le responsable de l’équipe valide la compétence après la démonstration de chacun.

## Traitement des lots et vérification

Le service écrit les événements par COPY binaire avec types explicites, sérialise les champs scalaires triés et vérifie les octets canoniques à l’aide des vecteurs du kit. Il garde une transaction par lot. La confirmation des copies et la libération du corps temporaire sont atomiques. Chaque passage périodique relit les 24 archives les plus récentes et jusqu’à 40 archives prioritaires selon la date du dernier contrôle, avec dédoublonnage. Le délai entre les départs tient compte du temps de calcul. La vérification manuelle relit tous les objets N1 connus. Les grandes files peuvent retarder la rotation des anciennes archives.
