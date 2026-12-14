const moreaAuth = (() => {
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  const rotr = (x, n) => (x >>> n) | (x << (32 - n));

  function sha256(data) {
    const bytes = data instanceof Uint8Array ? data : new TextEncoder().encode(data);
    const padded = new Uint8Array(((bytes.length + 9 + 63) >> 6) << 6);
    padded.set(bytes);
    padded[bytes.length] = 0x80;
    const view = new DataView(padded.buffer);
    view.setUint32(padded.length - 4, (bytes.length * 8) >>> 0, false);

    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    const w = new Uint32Array(64);

    for (let offset = 0; offset < padded.length; offset += 64) {
      for (let i = 0; i < 16; i += 1) w[i] = view.getUint32(offset + i * 4, false);
      for (let i = 16; i < 64; i += 1) {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i += 1) {
        const s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + s1 + ch + K[i] + w[i]) >>> 0;
        const s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (s0 + maj) >>> 0;
        h = g;
        g = f;
        f = e;
        e = (d + t1) >>> 0;
        d = c;
        c = b;
        b = a;
        a = (t1 + t2) >>> 0;
      }
      h0 = (h0 + a) >>> 0;
      h1 = (h1 + b) >>> 0;
      h2 = (h2 + c) >>> 0;
      h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0;
      h5 = (h5 + f) >>> 0;
      h6 = (h6 + g) >>> 0;
      h7 = (h7 + h) >>> 0;
    }

    const out = new Uint8Array(32);
    const outView = new DataView(out.buffer);
    [h0, h1, h2, h3, h4, h5, h6, h7].forEach((value, index) => outView.setUint32(index * 4, value, false));
    return out;
  }

  function concat(parts) {
    const length = parts.reduce((sum, part) => sum + part.length, 0);
    const out = new Uint8Array(length);
    let offset = 0;
    for (const part of parts) {
      out.set(part, offset);
      offset += part.length;
    }
    return out;
  }

  function hmac(key, message) {
    const block = 64;
    let normalized = key.length > block ? sha256(key) : key;
    if (normalized.length < block) {
      const padded = new Uint8Array(block);
      padded.set(normalized);
      normalized = padded;
    }
    const outer = new Uint8Array(block);
    const inner = new Uint8Array(block);
    for (let i = 0; i < block; i += 1) {
      outer[i] = normalized[i] ^ 0x5c;
      inner[i] = normalized[i] ^ 0x36;
    }
    return sha256(concat([outer, sha256(concat([inner, message]))]));
  }

  function pbkdf2(password, salt, iterations) {
    const pass = new TextEncoder().encode(password);
    const counter = new Uint8Array([0, 0, 0, 1]);
    let block = hmac(pass, concat([salt, counter]));
    const derived = block.slice();
    for (let i = 1; i < iterations; i += 1) {
      block = hmac(pass, block);
      for (let j = 0; j < derived.length; j += 1) derived[j] ^= block[j];
    }
    return derived;
  }

  function hexToBytes(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i += 1) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return out;
  }

  function bytesToHex(bytes) {
    let hex = "";
    for (const value of bytes) hex += value.toString(16).padStart(2, "0");
    return hex;
  }

  return { sha256, pbkdf2, hexToBytes, bytesToHex };
})();

if (typeof document !== "undefined") {
  const nav = document.getElementById("main-nav");
  const toggle = document.getElementById("nav-toggle");
  if (nav && toggle) {
    toggle.addEventListener("click", () => {
      const open = nav.classList.toggle("is-open");
      toggle.setAttribute("aria-expanded", String(open));
      toggle.setAttribute("aria-label", open ? "Cerrar menú" : "Abrir menú");
    });
    nav.addEventListener("click", (event) => {
      if (event.target.closest("a")) nav.classList.remove("is-open");
    });
  }

  const USER = "admin";
  const ITERATIONS = 80000;
  const SALT = "53f396c4a404c4a3b98ecfaf5a6e83c4";
  const PASSWORD_HASH = "e1e076dfc9869aececd462260f0a9f6b222c5e353a682ee27183078bf563f987";
  const SESSION_KEY = "morea-acceso";
  const ATTEMPT_KEY = "morea-acceso-intentos";
  const SESSION_MS = 8 * 60 * 60 * 1000;
  const LOCK_MS = 60 * 1000;
  const MAX_ATTEMPTS = 5;

  const gate = document.getElementById("gate");
  const studio = document.getElementById("studio");
  const form = document.getElementById("gate-form");
  const userField = document.getElementById("usuario");
  const passwordField = document.getElementById("clave");
  const enterButton = document.getElementById("entrar");
  const notice = document.getElementById("gate-notice");
  const SHEET_URL = "https://script.google.com/macros/s/AKfycbyOJD0hViFaM1pLh7DU3UKFvg1hsN18IhcGKXXBGM9msJ0pavknwlaNPzR6Amymej0kQA/exec";
  const seats = document.getElementById("seat-count");
  const guestName = document.getElementById("guest-name");
  const guestNames = document.getElementById("guest-names");
  const inviteForm = document.getElementById("invite-form");
  const result = document.getElementById("invite-result");
  const linkField = document.getElementById("invite-link");
  const status = document.getElementById("invite-status");
  const whatsapp = document.getElementById("open-whatsapp");
  const preview = document.getElementById("preview-invite");

  const sameText = (left, right) => {
    const length = Math.max(left.length, right.length);
    let diff = left.length ^ right.length;
    for (let i = 0; i < length; i += 1) {
      diff |= (left.charCodeAt(i) || 0) ^ (right.charCodeAt(i) || 0);
    }
    return diff === 0;
  };

  const readAttempts = () => {
    try {
      return JSON.parse(sessionStorage.getItem(ATTEMPT_KEY)) || { fails: 0, until: 0 };
    } catch {
      return { fails: 0, until: 0 };
    }
  };

  const sessionOpen = () => Number(sessionStorage.getItem(SESSION_KEY)) > Date.now();

  const showNotice = (message) => {
    notice.textContent = message;
    userField.setAttribute("aria-invalid", message ? "true" : "false");
    passwordField.setAttribute("aria-invalid", message ? "true" : "false");
  };

  const showStudio = (open) => {
    gate.hidden = open;
    studio.hidden = !open;
    if (open) seats.focus();
  };

  const guestLink = (count, inviteId) => {
    const url = new URL("https://moreacreativa.com/eventos.html");
    url.searchParams.set("lugares", String(count));
    url.searchParams.set("inv", inviteId);
    return url.href;
  };

  const renderGuestNames = () => {
    const total = Number(seats.value) || 1;
    const typed = [...guestNames.querySelectorAll("input")].map((input) => input.value);
    guestNames.replaceChildren();
    for (let person = 2; person <= total; person += 1) {
      const label = document.createElement("label");
      const input = document.createElement("input");
      input.id = "guest-name-" + person;
      input.maxLength = 80;
      input.required = true;
      input.autocomplete = "name";
      input.value = typed[person - 2] || "";
      label.htmlFor = input.id;
      label.append("Persona " + person, input);
      guestNames.append(label);
    }
  };

  const inviteId = () => {
    const bytes = new Uint8Array(6);
    crypto.getRandomValues(bytes);
    return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  };

  const recordInvitation = (fields) => {
    if (!/^https:\/\/script\.google\.com\/macros\/s\/[\w-]+\/exec$/.test(SHEET_URL)) return false;
    const frame = document.createElement("iframe");
    frame.name = "sheet-log";
    frame.hidden = true;
    frame.setAttribute("aria-hidden", "true");
    const form = document.createElement("form");
    form.method = "POST";
    form.action = SHEET_URL;
    form.target = frame.name;
    form.acceptCharset = "UTF-8";
    for (const [key, value] of Object.entries(fields)) {
      const input = document.createElement("input");
      input.type = "hidden";
      input.name = key;
      input.value = value;
      form.append(input);
    }
    document.body.append(frame, form);
    form.submit();
    window.setTimeout(() => {
      form.remove();
      frame.remove();
    }, 4000);
    return true;
  };

  const invitationMessage = (count, href) => {
    const places = count === 1 ? "1 lugar" : count + " lugares";
    const reserved = count === 1 ? "reservado" : "reservados";
    return "Hola, queremos invitarte a nuestro casamiento.\nDani y Fede\n\n" +
      places + "\nTenemos " + reserved + " " + places +
      " para ti.\n\n¡Te esperamos! Confirma tu asistencia.\n" + href;
  };

  const copyText = async (value, field) => {
    try {
      await navigator.clipboard.writeText(value);
      return true;
    } catch {
      field.focus();
      field.select();
      return false;
    }
  };

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const attempts = readAttempts();
    const wait = attempts.until - Date.now();
    if (wait > 0) {
      showNotice("Demasiados intentos. Volvé a probar en un minuto.");
      return;
    }

    enterButton.disabled = true;
    showNotice("");
    const enteredUser = userField.value.trim();
    const enteredPassword = passwordField.value;
    const derived = moreaAuth.bytesToHex(moreaAuth.pbkdf2(enteredPassword, moreaAuth.hexToBytes(SALT), ITERATIONS));
    const valid = sameText(enteredUser, USER) && sameText(derived, PASSWORD_HASH);
    passwordField.value = "";

    if (!valid) {
      const fails = attempts.fails + 1;
      const next = { fails, until: fails >= MAX_ATTEMPTS ? Date.now() + LOCK_MS : 0 };
      if (fails >= MAX_ATTEMPTS) next.fails = 0;
      sessionStorage.setItem(ATTEMPT_KEY, JSON.stringify(next));
      showNotice(next.until ? "Demasiados intentos. Volvé a probar en un minuto." : "Esos datos no coinciden.");
      enterButton.disabled = false;
      passwordField.focus();
      return;
    }

    sessionStorage.removeItem(ATTEMPT_KEY);
    sessionStorage.setItem(SESSION_KEY, String(Date.now() + SESSION_MS));
    enterButton.disabled = false;
    showStudio(true);
  });

  document.getElementById("leave").addEventListener("click", () => {
    sessionStorage.removeItem(SESSION_KEY);
    result.hidden = true;
    status.textContent = "";
    linkField.value = "";
    showNotice("");
    showStudio(false);
    userField.focus();
  });

  inviteForm.addEventListener("submit", (event) => {
    event.preventDefault();
    if (!sessionOpen()) {
      showStudio(false);
      return;
    }
    const name = guestName.value.trim();
    const count = Number(seats.value);
    const companions = [...guestNames.querySelectorAll("input")].map((input) => input.value.trim());
    if (!name || !/^[1-5]$/.test(String(count)) || companions.some((item) => !item)) {
      status.textContent = "Escribí el nombre de cada persona y elegí los lugares.";
      return;
    }
    const id = inviteId();
    const href = guestLink(count, id);
    const message = invitationMessage(count, href);
    const saved = recordInvitation({
      accion: "alta",
      nombre: name,
      lugares: String(count),
      companions: companions.join(", "),
      enlace: href,
      inv: id
    });
    linkField.value = href;
    preview.href = href;
    whatsapp.href = "https://wa.me/?text=" + encodeURIComponent(message);
    result.hidden = false;
    status.textContent = saved ? "Enlace listo y anotado en la hoja." : "Enlace listo para enviar.";
  });

  const clearInvite = () => {
    result.hidden = true;
    status.textContent = "";
  };

  seats.addEventListener("change", () => {
    renderGuestNames();
    clearInvite();
  });
  guestName.addEventListener("input", clearInvite);
  guestNames.addEventListener("input", clearInvite);
  renderGuestNames();

  document.getElementById("copy-link").addEventListener("click", async () => {
    const copied = await copyText(linkField.value, linkField);
    status.textContent = copied ? "Enlace copiado." : "El enlace está seleccionado para copiar.";
  });

  document.getElementById("copy-message").addEventListener("click", async () => {
    const count = Number(seats.value);
    const message = invitationMessage(count, linkField.value);
    const copied = await copyText(message, linkField);
    status.textContent = copied ? "Mensaje copiado." : "No se pudo copiar el mensaje.";
  });

  showStudio(sessionOpen());
}
