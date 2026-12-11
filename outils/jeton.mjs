#!/usr/bin/env node
/* Raysonable : obtenir une seule fois le jeton d'actualisation YouTube de l'outil de la chaîne.
   Droits demandés (11/12/2026) : youtube.force-ssl (envoyer, modifier titre, date et visibilité, lister les vidéos,
   vignettes) et yt-analytics.readonly (lire les statistiques).
   Sans dépendance ; Node 18 ou plus. Rien n'est écrit sur le disque, rien n'est envoyé ailleurs qu'à Google.
   Lancement :  node jeton.mjs
   1. Coller l'ID client, puis le code secret du client (il ne s'affiche pas).
   2. Ouvrir l'adresse affichée dans un navigateur, donner l'accord avec le compte de la chaîne.
   3. Navigateur sur cette machine : le retour est automatique. Sur un autre appareil (téléphone) : la page 127.0.0.1 ne
      s'ouvre pas, c'est normal ; copier son adresse entière et la coller ici.
   Flux OAuth « application de bureau » avec PKCE et contrôle d'état. Même logique que « youtube.mjs jeton » du dépôt privé. */
import http from 'node:http';
import crypto from 'node:crypto';
import readline from 'node:readline/promises';
import {Writable} from 'node:stream';

const SCOPE = ['https://www.googleapis.com/auth/youtube.force-ssl',
  'https://www.googleapis.com/auth/yt-analytics.readonly'].join(' ');

async function identifiants() {
  if (process.env.YT_CLIENT_ID && process.env.YT_CLIENT_SECRET) return [process.env.YT_CLIENT_ID, process.env.YT_CLIENT_SECRET];
  let muet = false;
  const sortie = new Writable({write(t, _e, fin) { if (!muet) process.stdout.write(t); fin(); }});
  const rl = readline.createInterface({input: process.stdin, output: sortie, terminal: !!process.stdin.isTTY});
  const id = (await rl.question('ID client : ')).trim();
  process.stdout.write('Code secret du client (il ne s\'affiche pas) : ');
  muet = true;
  const cle = (await rl.question('')).trim();
  muet = false;
  rl.close();
  process.stdout.write('\n');
  return [id, cle];
}

async function principal() {
  const [id, cle] = await identifiants();
  if (!id || !cle) throw new Error('ID client et code secret nécessaires');
  const verif = crypto.randomBytes(32).toString('base64url');
  const defi = crypto.createHash('sha256').update(verif).digest('base64url');
  const etat = crypto.randomBytes(16).toString('hex');
  const serveur = http.createServer();
  await new Promise((ok) => serveur.listen(0, '127.0.0.1', ok));
  const retour = `http://127.0.0.1:${serveur.address().port}`;
  const url = 'https://accounts.google.com/o/oauth2/v2/auth?' + new URLSearchParams({client_id: id, redirect_uri: retour,
    response_type: 'code', scope: SCOPE, access_type: 'offline', prompt: 'consent', state: etat,
    code_challenge: defi, code_challenge_method: 'S256'});
  console.log('\n1) Ouvre cette adresse dans un navigateur et donne ton accord avec le compte de la chaîne :\n\n' + url + '\n');
  console.log('2) Sur un téléphone, la page « 127.0.0.1 » ne s\'ouvre pas à la fin : c\'est normal. Copie son adresse');
  console.log('   entière (barre d\'adresse) et colle-la ci-dessous, puis Entrée, dans les 10 minutes.\n');
  const lire = (texte) => {
    const q = new URL(texte.trim(), retour).searchParams;
    if (q.get('error')) throw new Error('refusé : ' + q.get('error'));
    if (q.get('state') !== etat) throw new Error('ce n\'est pas l\'adresse de cette demande : on recommence');
    if (!q.get('code')) throw new Error('pas de code dans cette adresse');
    return q.get('code');
  };
  const rl = readline.createInterface({input: process.stdin, output: process.stdout, terminal: !!process.stdin.isTTY});
  const code = await Promise.race([
    new Promise((ok, ko) => serveur.on('request', (req, res) => {
      try { const c = lire(req.url); res.end('C\'est bon : retourne au terminal.'); ok(c); }
      catch (e) { res.end(e.message); ko(e); }
    })),
    rl.question('Adresse collée : ').then(lire),
  ]).finally(() => rl.close());
  serveur.close();
  const r = await fetch('https://oauth2.googleapis.com/token', {method: 'POST', body: new URLSearchParams({code,
    client_id: id, client_secret: cle, redirect_uri: retour, grant_type: 'authorization_code', code_verifier: verif})});
  const j = await r.json();
  if (!j.refresh_token) throw new Error(`pas de jeton d'actualisation (${r.status}) : ${j.error || JSON.stringify(j)}`);
  const accordes = (j.scope || '').split(' ');
  const manque = SCOPE.split(' ').filter((x) => !accordes.includes(x));
  if (manque.length) console.log('\nAttention : droits non accordés : ' + manque.join(', ') + ' (cases décochées à l\'écran d\'accord ?)');
  console.log('\n3) Ton jeton (secret YT_REFRESH_TOKEN). Copie-le dans ton gestionnaire de mots de passe, puis tape « clear » :\n');
  console.log(j.refresh_token + '\n');
}

principal().catch((e) => { console.error('Arrêt : ' + e.message); process.exit(1); });
