// Store do RemoteAuth: guarda a sessão do WhatsApp, criptografada (AES-256-GCM),
// como anexo de um Release num repositório PRIVADO do GitHub.
// Anexos podem ser apagados, então o repositório não cresce a cada backup.
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const { GITHUB_TOKEN, GITHUB_SESSION_REPO, SESSION_SECRET } = process.env;
const TAG = "whatsapp-session";
const DATA_PATH = path.resolve("./.wwebjs_auth/");

const enabled = Boolean(GITHUB_TOKEN && GITHUB_SESSION_REPO && SESSION_SECRET);

async function gh(url, options = {}) {
    const res = await fetch(url.startsWith("http") ? url : `https://api.github.com/repos/${GITHUB_SESSION_REPO}${url}`, {
        ...options,
        headers: {
            Authorization: `Bearer ${GITHUB_TOKEN}`,
            Accept: "application/vnd.github+json",
            ...options.headers,
        },
    });
    if (!res.ok && res.status !== 404) {
        throw new Error(`GitHub ${res.status}: ${await res.text()}`);
    }
    return res;
}

let releasePromise;
function getReleaseId() {
    releasePromise ??= (async () => {
        // Se o repositório não existir ou o token não tiver acesso, falha aqui
        const repo = await gh("");
        if (repo.status === 404) throw new Error("Repositório não encontrado ou token sem acesso");
        if (!(await repo.json()).private) throw new Error("O repositório da sessão precisa ser PRIVADO");

        let res = await gh(`/releases/tags/${TAG}`);
        if (res.status === 404) {
            res = await gh("/releases", { method: "POST", body: JSON.stringify({ tag_name: TAG, name: TAG }) });
        }
        if (!res.ok) throw new Error("Não foi possível criar o Release (o repositório tem um README?)");
        return (await res.json()).id;
    })().catch(err => { releasePromise = undefined; throw err; });
    return releasePromise;
}

async function listAssets() {
    const id = await getReleaseId();
    return (await gh(`/releases/${id}/assets?per_page=100`)).json();
}

// Versões de uma sessão, da mais nova para a mais antiga
async function versions(session) {
    const name = path.basename(session);
    return (await listAssets())
        .filter(a => a.name.startsWith(`${name}.`) && a.state === "uploaded")
        .sort((a, b) => b.name.localeCompare(a.name));
}

const key = () => crypto.createHash("sha256").update(SESSION_SECRET).digest();

function encrypt(data) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", key(), iv);
    const body = Buffer.concat([cipher.update(data), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), body]);
}

function decrypt(data) {
    const decipher = crypto.createDecipheriv("aes-256-gcm", key(), data.subarray(0, 12));
    decipher.setAuthTag(data.subarray(12, 28));
    return Buffer.concat([decipher.update(data.subarray(28)), decipher.final()]);
}

const store = {
    async sessionExists({ session }) {
        return (await versions(session)).length > 0;
    },

    async save({ session }) {
        // Um erro aqui não pode derrubar o servidor: o próximo backup tenta de novo
        try {
            const name = path.basename(session);
            // O local do .zip muda entre versões da biblioteca
            const zip = [path.join(DATA_PATH, `${name}.zip`), `${session}.zip`].find(p => fs.existsSync(p));
            if (!zip) throw new Error("arquivo .zip da sessão não encontrado");

            const old = await versions(session);
            const id = await getReleaseId();
            const res = await gh(`https://uploads.github.com/repos/${GITHUB_SESSION_REPO}/releases/${id}/assets?name=${name}.${Date.now()}.enc`, {
                method: "POST",
                headers: { "Content-Type": "application/octet-stream" },
                body: encrypt(await fs.promises.readFile(zip)),
            });
            if (!res.ok) throw new Error(`upload falhou (${res.status})`);

            // Só apaga as antigas depois que a nova subiu
            for (const a of old) await gh(`/releases/assets/${a.id}`, { method: "DELETE" });
            console.log(`Sessão ${name} salva no GitHub`);
        } catch (err) {
            console.error("Erro ao salvar a sessão no GitHub:", err.message);
        }
    },

    async extract({ session, path: destination }) {
        const [latest] = await versions(session);
        const res = await gh(`/releases/assets/${latest.id}`, { headers: { Accept: "application/octet-stream" } });
        if (!res.ok) throw new Error("Falha ao baixar a sessão");
        await fs.promises.mkdir(path.dirname(path.resolve(destination)), { recursive: true });
        await fs.promises.writeFile(destination, decrypt(Buffer.from(await res.arrayBuffer())));
    },

    async delete({ session }) {
        for (const a of await versions(session)) await gh(`/releases/assets/${a.id}`, { method: "DELETE" });
    },
};

// Números que já têm sessão salva
async function listSessionIds() {
    const ids = (await listAssets()).map(a => a.name.match(/^RemoteAuth-(\d+)\./)?.[1]).filter(Boolean);
    return [...new Set(ids)];
}

module.exports = { enabled, store, listSessionIds };
