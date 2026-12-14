# Preuves — équipe team-data

Cochez un point (`- [x]`) seulement quand vous l'avez **constaté**, et écrivez sa preuve juste en dessous : commande lancée et résultat, requête SQL, capture (fichier dans `preuves/`). Le jury refait les mêmes vérifications.

## Partie 1 — Démarrer le socle

- [x] `docker compose up -d --pull never` démarre les 12 services, réseau coupé
- [x] `GET /health` répond `healthy` avec `hot`, `n1`, `n2`, `n3`
- [x] Grafana s'ouvre sur `http://localhost:${HK_GRAFANA_PORT}` sans mot de passe
- [x] Grafana s'ouvre sur la Synthèse du jury ; les 6 tableaux de bord des épreuves sont présents
- [x] les tests de `api/tests` passent
- [x] un lot du générateur arrive sur `/ingest/batch`
- [ ] chaque membre de l'équipe sait réinitialiser la plateforme

## Partie 2 — Recevoir les lots sans se faire tromper

- [x] un lot valide du générateur est accepté (`202`)
- [x] chaque lot fautif de `sample-corpus` reçoit le code attendu
- [x] un lot qui cumule plusieurs défauts reçoit le code du premier contrôle raté
- [x] un lot signé correctement mais avec une autre clé est refusé en `403`
- [x] un rejeu est refusé en `409`, un lot décalé de 5 min en `422`
- [x] après chaque refus : aucune ligne dans `events` ni `custody`, aucun objet MinIO, une ligne dans `rejections`
- [x] au-delà de 20 000 événements/s, `hk_pow_difficulty` passe à 8 en moins de 2 s, puis revient à 6
- [ ] les 6 métriques de la partie, `hk_rejections_total{cause}` et `hk_pow_window_events` bougent dans Grafana
- [x] tableaux de bord A, B et D : aucune case « pas de mesure » dans la lecture simple

## Partie 3 — Nettoyer, ranger, prouver

- [x] aucune IP, aucun `subject_id`, aucun `actor` en clair dans `events`, N1, N2, N3 ni dans `docker compose logs`
- [x] aucun secret des lots de test ne se retrouve en clair, nulle part
- [ ] chaque lot accepté a 1 ligne `custody`, ses lignes `events` et un objet dans N1, N2 et N3 en moins de 5 s
- [x] racine Merkle et `current_hash` recalculés à la main identiques aux nôtres
- [x] après 100 lots envoyés en parallèle, la chaîne n'a aucune branche
- [x] suppression ou écrasement d'un objet N2/N3 avec le compte root refusé
- [x] `/storage/status` répond selon le schéma ; zones 3 et 4 de Grafana alimentées
- [x] tableau de bord G : « secrets suspects restés en clair » reste à 0

## Partie 4 — Détecter et réparer

- [x] un octet modifié dans un objet N1 : incident en moins de 15 s
- [x] objet N1 réparé depuis N2 sans action humaine ; incident clos dans l'audit
- [x] N2 arrêté : ingestion sans `5xx`, N2 indisponible visible dans Grafana en moins de 30 s
- [x] N2 relancé : objets manquants rattrapés en moins de 2 min
- [ ] âge de la dernière vérification sous 15 s
- [x] tableaux de bord C et F : toutes les cases de la lecture simple alimentées pendant ces essais

## Partie 5 — Enquêter sans surveiller

- [x] sans rôle, dossier ou justification : `403` et une ligne d'audit
- [x] avec les trois en-têtes : résultat masqué, preuve Merkle valide, historique de garde
- [x] une seule approbation : pas de contenu déchiffré ; deux : contenu déchiffré, audité
- [x] export massif refusé
- [x] après effacement : données du sujet illisibles partout, Merkle et chaîne de garde toujours valides
- [x] l'effacement exige les deux approbations et laisse une preuve consultable
- [x] chaîne `audit_log` recalculée intacte ; zone 5 de Grafana alimentée
- [x] tableau de bord G : accès refusés, exports bloqués, personnes effacées, « journal d'audit intact » affichés

## Partie 6 — Tenir la charge et remettre

- [ ] 60 s à 15 000 événements/s : zéro `500`, zéro lot légitime perdu, p99 ≤ 50 ms
- [ ] pic au-delà de 20 000 événements/s : lots légitimes acceptés, PoW invalides refusés en `429`, `/health` en moins d'1 s
- [x] les 14 métriques obligatoires et les 15 de tableau de bord exposées ; les 5 zones de la War Room avec des données réelles
- [x] la Synthèse et les 6 tableaux de bord des épreuves alimentés pendant nos essais (aucune case « pas de mesure »)
- [ ] `validate.py --base-url` et `preflight-submission.py --stage final` : PASS
- [x] archive décompressée dans un dossier neuf : démarre réseau coupé, `healthy` en moins de 5 min
- [x] `README.md` complet, aucun `.env` ni clé privée dans l'archive

## Relevé du 14 décembre 2026

Les cases ouvertes correspondent à des exigences non démontrées intégralement. Aucun résultat du jury privé n'est supposé.

Depuis la racine, avec le kit voisin et les images locales, sur une pile de test neuve exclusivement. Le test écrit dans les volumes isolés, modifie un objet de test et efface une clé de test.

```sh
docker compose build --pull=false api
docker compose -p hkverify26 up -d --pull never --no-build hot warm-n1 cold-n2 cold-n3 storage-init
docker compose -p hkverify26 run --rm --no-deps -e HK_ISOLATED_TEST=yes -e PYTHONPATH=/srv -v "./api/tests:/tests:ro" -v "../Phase 1 HK_2026/KIT/sample-corpus:/samples:ro" api python /tests/integration.py
docker compose -p hkverify26 run --rm --no-deps -e HK_ISOLATED_TEST=yes -e PYTHONPATH=/srv -v "./api/tests:/tests:ro" -v "../Phase 1 HK_2026/KIT/sample-corpus:/samples:ro" api python /tests/resilience.py
docker compose -p hkverify26 down
```

- Partie 1. Validateur public avec --base-url http://localhost:19443, 11 contrôles PASS. Santé HTTP 200 healthy, métriques requises et complémentaires présentes, stockage et intégrité HTTP 200. GET Grafana /api/search sans identifiants liste Synthèse, War Room et A/B/C/D/F/G. Cinq tests pytest des vecteurs passent sous Python 3.15. Module des schémas ignoré sous Windows faute de Pydantic, contrôles de dates exécutés dans Docker.
- Partie 2. integration.py utilise les huit lots du générateur avec identifiants renouvelés en conservant le doublon et dates rafraîchies sauf le lot futur. Les logs signés restent inchangés. Codes dans l'ordre 202, 202, 202, 403 signature, 202, 409 replay, 429 pow, 422 clock. Quatre envois simultanés du même lot donnent une acceptation. Les défauts combinés s'arrêtent à pow puis hash. Clé différente refusée. Dates non UTC, incomplètes ou numériques refusées. resilience.py vérifie directement la fenêtre à 20 000 puis 20 001 puis après 1,05 s, soit 6, 8, 6.
- Partie 3. Copies N1/N2/N3 identiques sur le premier lot. Test isolé en 0,625 s puis 1,037 s. En chevauchement avec la charge, observation après 5,914 s avec un délai de lecture N1 dépassé. Cent lots de 500 événements signés, huit clients concurrents, 100 HTTP 202 et chaîne recalculée valide. Ce test réutilise des logs signés et varie les enveloppes.
- Partie 4. Premier essai avec arrêt de cold-n2 dans hkverify26 avant resilience.py puis redémarrage pendant l'essai. N2 unhealthy, 100 lots acceptés, file vidée en 50,25 s depuis le début. Un octet altéré puis rétabli automatiquement en 0,76 s. Second essai avec N2 actif, récupération en 1,08 s. POST /integrity/verify vérifie aussi la restauration à la demande.
- Partie 5. integration.py contrôle les trois en-têtes individuellement, le refus 403 avec une approbation ou limit=101, la preuve masquée avec chemin Merkle valide, la restitution autorisée du champ actor avant effacement sur base vierge et son absence après. Effacement refusé avec jeton seul, accepté avec les deux approbations. Audit accessible et deux chaînes recalculées valides.
- Partie 6. En panne, 1 345 événements/s et p99 client 4 784 ms. Deuxième essai avec 80 sujets, N2 disponible et autre activité simultanée, 1 070 événements/s et p99 client 6 405 ms. Ces scénarios ne sont pas directement comparables. La cible de 15 000 événements/s sur 60 s et le p99 serveur de 50 ms ne sont pas démontrés. Les panneaux Grafana n'ont pas tous été inspectés.

## Complément de recette du 14 décembre · version optimisée

Cette campagne complète les résultats précédents. Les contraintes de charge et les panneaux incomplets restent ouverts. Les vérifications portent sur les données synthétiques utilisées.

### Environnement et reproduction

Le venv Python 3.12.10 dédié au générateur contient cryptography 50.0.2. Avec pytest et Pydantic installés dans ce venv, la commande python -m pytest api/tests -q donne 10 réussites et aucune exclusion. L'empreinte de la clé publique DER a été recalculée avec SHA256.ComputeHash et comparée à la clé du générateur et aux variables de configuration. Le validateur du KIT signale un SHA256SUMS.txt absent de la distribution. Le verrou de neuf images passe validate-lock. La provenance des archives Docker reste à confirmer avec les organisateurs.

Pour répéter sur une pile jetable avec des volumes vierges, employer les variables du générateur DEV, les ports API 29443 et Grafana 29300, le dossier voisin du kit et une clé DEV existante. Ne pas exécuter campaign.py contre des volumes de travail. Le script vérifie les contrôles en écrivant des données de test, en tentant de supprimer une version protégée, en altérant N1 et en détruisant une clé de test.

```powershell
$env:HK_PUBLIC_PORT = '29443'
$env:HK_GRAFANA_PORT = '29300'
New-Item -ItemType Directory -Force tmp
docker compose -p hkrecette26 up -d --pull never --no-build
python "../Phase 1 HK_2026/KIT/generator-dev/hk2026_generator.py" generate --seed 7741 --count 80 --scenario secret_leak --created-at now --difficulty 8 --private-key "../HK2026_dev_keys/dev-private.pem" --output tmp/controle-dev.json
docker compose -p hkrecette26 run --rm --no-deps -e HK_ISOLATED_TEST=yes -e PYTHONPATH=/srv:/generator -v "./api/tests:/tests:ro" -v "./tmp/controle-dev.json:/batch.json:ro" -v "../Phase 1 HK_2026/KIT/generator-dev/hk2026_generator.py:/generator/hk2026_generator.py:ro" api python /tests/campaign.py
python api/tests/measure.py "../Phase 1 HK_2026/KIT/generator-dev" "../HK2026_dev_keys/dev-private.pem"
python api/tests/peak.py "../Phase 1 HK_2026/KIT/generator-dev" "../HK2026_dev_keys/dev-private.pem"
python api/tests/grafana_check.py
docker compose -p hkrecette26 down
```

### Résultats des contrôles

- Partie 1. GET Grafana /api/dashboards/home renvoie la Synthèse du jury. GET /api/search liste les six épreuves et la War Room.
- Partie 2. Le script campaign.py signe un autre lot avec une clé P-256 indépendante et valide sa signature avant le refus 403. Le décalage de cinq minutes donne 422 et le rejeu 409. Pour chacune des sept causes, une ligne de rejet supplémentaire et des nombres inchangés de lignes events, custody et de versions d’objets sur chacun des trois nœuds.
- Partie 3. Lot secret_leak de 80 événements. Égalité des trois copies, des feuilles du manifeste et de la base. Recalcul indépendant de la racine et du maillon avec hashlib. Tentatives de suppression par le compte racine sur les versions N2 et N3 refusées avec InvalidRequest, verrou COMPLIANCE. Les quatre champs personnels des événements sont absents des archives et des lignes Hot du lot. Aucune occurrence de ces identifiants ni du préfixe des secrets DEV sur les sorties contrôlées de docker compose logs api hot warm-n1 cold-n2 cold-n3. Aucune occurrence HKDEV- dans content_masked. Le détecteur officiel reconnaissait le marqueur SECRET suivi de deux-points. Après remplacement par MASQUE, hk_db_secret_scan_suspects reste à zéro sur la pile neuve pendant le relevé. Validation de GET /storage/status contre KIT/contracts/storage-status.schema.json avec jsonschema réussie. Copies confirmées en 0,48 s puis 1,858 s sur le lot de contrôle. Le retard sous charge dépasse 5 s.
- Partie 4. docker compose -p hkrecette26 stop cold-n2 puis campaign.py avec l'argument outage. Grafana retourne hk_storage_healthy pour n2 à zéro après 4,16 s. HTTP 202 pendant la panne. Après start cold-n2 et dix secondes d’attente, trois nœuds sains et retard nul. Réparation N1 autonome en 7,76 s puis 7,36 s. Âge maximal du dernier contrôle observé à 18,17 s sous charge, retard de réplication maximal à 11,54 s.
- Partie 5. Trois refus forensiques, un export bloqué et un sujet effacé sur le premier passage. Accès masqué et déchiffrement vérifiés avant et après effacement. Chaînes recalculées valides. Les panneaux de la zone 5 et de G ont renvoyé des mesures.
- Partie 6. Campagne de 60 s avec huit clients et lots mixtes de 500 produits par le générateur. 144 envois sur 1 800 créneaux, tous HTTP 202, 1 656 créneaux manqués. Débit 1 155,7 événements/s en incluant la vidange, p99 client 8 303,5 ms. Aucun des 144 lots sous 50 ms, p99 serveur au-delà du dernier seuil fini de 2,5 s. Pic borné de 44 lots, 9 acceptations valides et 35 refus PoW attendus. Maximum échantillonné de 9 000 événements dans la fenêtre, difficulté 6, santé en 1,921 s au pire. Ces mesures précèdent la séparation de la file des refus. Aucune amélioration de débit n'est revendiquée.
- Grafana. Les séries Prometheus et les tables SQL ont été interrogées par les API Grafana. Sur 15 minutes, nombre de panneaux avec au moins une série numérique ou une table non vide, Synthèse 12/16, War Room 16/16, A 13/16, B 11/14, C 12/12, D 11/12, F 12/12, G 12/12. Les 11 absences concernent les métriques par conteneur et la comparaison des refus du panneau D. cAdvisor a signalé des erreurs de lecture de mount-id sous Docker Desktop. La requête de comparaison de D ne renvoie aucune série dans ce contexte. Les tableaux du jury sont inchangés. Le comptage des réponses ne garantit pas le rendu dans le navigateur.

### Démarrage sans accès extérieur

Archive produite par remettre.py, décompressée dans un dossier neuf. Surcharge de test uniquement pour build.network=none et internal=true sur application et data. Fichier de configuration local injecté hors archive. Construction docker compose build --no-cache --pull=false api puis docker compose up -d --pull never --no-build. docker network inspect confirme les deux réseaux internes. Les 12 services ont démarré, storage-init est sorti avec le code 0, les 11 autres restent lancés. GET /health dans le conteneur API indique healthy après 94,81 s, construction incluse. Seuls les documents de remise ont ensuite évolué. Le contrôle du ZIP exclut .env et les clés. Le validateur public sur la pile de travail a réussi ses 11 contrôles.

## Recette complémentaire · candidat v2

Cette section donne les derniers résultats. Les relevés ci-dessus sont historiques.

- Tests dans le venv dédié, 11 réussites. La comparaison des octets canoniques inclut les huit lots, des caractères de contrôle, accents, Unicode et un décalage horaire. campaign.py a vérifié le protocole COPY binaire, les hashes, la conformité des trois copies, les deux refus de suppression WORM, les sept rejets sans effet métier, le contrôle d’accès, l’effacement et les deux chaînes. Sur ce lot de 80 événements, les copies ont été constatées après 1,19 s et la restauration autonome après 2,15 s.
- Pile isolée hk2026-retest26, profil compose.desktop.yml du README. Les commandes de la première campagne utilisent ce nouveau nom de projet et le même port 29443. Sur le port 29300, GET /api/dashboards/home, /api/search, /api/dashboards/uid, requêtes de séries Prometheus et requêtes SQL via /api/ds/query. Deux accès autorisés successifs à /audit/access?limit=1 ont donné des séquences croissantes. Après ces accès, python api/tests/grafana_check.py a rendu Synthèse 16/16, War Room 16/16, A 16/16, B 14/14, C 12/12, D 12/12, F 12/12 et G 12/12. Sur 15 minutes, chaque panneau a eu au moins une série finie ou une ligne SQL. Ce test ne garantit ni la disponibilité de chaque série à toute seconde ni le rendu graphique. La configuration de Prometheus et sa règle de réception réseau ont été validées avec promtool. Aucun fichier du dossier jury modifié.
- Les 110 panneaux sont vérifiés avec le profil local Desktop. Sur Linux standard le kit conserve cAdvisor Docker et les douze services. Les données de la pile de test ne sont pas transférées dans la pile de travail. Le compteur PostgreSQL des refus peut diverger du compteur applicatif après un redémarrage, car le second est réinitialisé.
- Essai de transactions groupées à 884,8 événements/s abandonné. Sur la version binaire, un premier essai a rencontré cinq rejeux causés par des graines réutilisées. Le script measure.py utilise désormais une plage de graines distincte. Dernière campagne, graine 310092139984789504, fenêtre 60 s, 8 clients, 95 lots de 500 expédiés sur 1 800 prévus, 95 HTTP 202, aucun autre code, 1 705 envois manqués, 64,01 s avec vidange, 742,1 événements/s, p99 client 13 521,8 ms, 0/95 à 50 ms côté serveur et p99 supérieur à 2,5 s. La pile de travail et celle de recette partageaient la machine.
- Pic borné à 44 lots de 500, 9 acceptations et 35 refus PoW attendus. Fenêtre maximale échantillonnée de 2 500 événements, difficulté observée 6 et santé au pire en 3,219 s. La transition à 8 est testée directement par resilience.py mais demeure non démontrée sous charge HTTP. Sur le relevé Grafana de 15 minutes incluant plusieurs essais, le retard maximal de réplication atteint 14,81 s et l’âge maximal du dernier contrôle 43,06 s. La file est revenue à zéro. Les deux seuils restent ouverts.
- Confirmation humaine attendue après démonstration de la réinitialisation par chaque membre. Voir le protocole dans README.md.
