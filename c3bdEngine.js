/**
 * C3BD Engine — Cifrado César por Conversión Binario-Decimal
 * 100% Local, determinista y reversible (soportando 8, 32 y 64 bits).
 */

const C3BD_ALFABETO = [
  "", "A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K", "L", "M",
  "N", "Ñ", "O", "P", "Q", "R", "S", "T", "U", "V", "W", "X", "Y", "Z"
];
// Nota: A=1 .. Z=27 con Ñ=15; el espacio (28) se calcula dinámicamente.
const MAPA_LETRA_A_NUM = {};
C3BD_ALFABETO.forEach((l, i) => {
  if (i > 0) MAPA_LETRA_A_NUM[l] = i;
});

/**
 * Codifica un objeto JSON a Base64URL (seguro para enlaces de WhatsApp/Gmail)
 */
function codificarBase64URL(obj) {
  const jsonStr = JSON.stringify(obj);
  const bytes = new TextEncoder().encode(jsonStr);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Decodifica un Base64URL de vuelta a objeto JSON
 */
function decodificarBase64URL(b64url) {
  let b64 = b64url.replace(/-/g, "+").replace(/_/g, "/");
  while (b64.length % 4) b64 += "=";
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  const jsonStr = new TextDecoder().decode(bytes);
  return JSON.parse(jsonStr);
}

/**
 * Genera una semilla numérica aleatoria de longitud dada
 */
function generarSemillaAleatoria(longitud = 12) {
  const arr = new Uint32Array(longitud);
  crypto.getRandomValues(arr);
  let s = "";
  for (let i = 0; i < longitud; i++) {
    s += (arr[i] % 10).toString();
  }
  return s;
}

/**
 * Genera una contraseña de permutación biyectiva de 0..bits (bits + 1 posiciones)
 */
function generarPermutacionAleatoria(bits = 32) {
  const total = bits + 1;
  const arr = Array.from({ length: total }, (_, i) => i);
  const rand = new Uint32Array(total);
  crypto.getRandomValues(rand);
  for (let i = total - 1; i > 0; i--) {
    const j = rand[i] % (i + 1);
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

/**
 * Deriva una semilla específica para un mensaje usando el contexto (ctx)
 */
function derivarSemilla(semillaBase, ctx) {
  const baseDigits = semillaBase.toString().replace(/\D/g, "") || "652421";
  let extra = "";
  for (let i = 0; i < ctx.length; i++) {
    extra += (ctx.charCodeAt(i) % 10).toString();
  }
  let res = "";
  for (let i = 0; i < baseDigits.length; i++) {
    const b = parseInt(baseDigits[i], 10);
    const e = parseInt(extra[i % extra.length] || "0", 10);
    res += ((b + e) % 10).toString();
  }
  return res;
}

/**
 * Convierte un número a binario de longitud fija
 */
function aBinario(num, bits) {
  return num.toString(2).padStart(bits, "0");
}

/**
 * Aplica permutación dinámica rotativa
 */
function permutarBits(bloqueStr, perm, offset) {
  const n = perm.length;
  const res = new Array(n);
  for (let i = 0; i < n; i++) {
    const p = perm[(i + offset) % n];
    res[p] = bloqueStr[i];
  }
  return res.join("");
}

/**
 * Revierte la permutación dinámica rotativa
 */
function desPermutarBits(bloquePerm, perm, offset) {
  const n = perm.length;
  const res = new Array(n);
  for (let i = 0; i < n; i++) {
    const p = perm[(i + offset) % n];
    res[i] = bloquePerm[p];
  }
  return res.join("");
}

/**
 * Calcula el bloque MAC determinista a partir de los bloques y la semilla MAC
 */
function calcularBloqueMAC(bloques, semillaMac, bits) {
  const totalLen = bits + 1;
  const macDigits = semillaMac.toString().replace(/\D/g, "").split("").map(Number);
  let bitsExtraidos = "";
  for (let i = 0; i < totalLen; i++) {
    const d = macDigits[i % macDigits.length];
    const bloque = bloques[(i + d) % bloques.length];
    bitsExtraidos += bloque[(d + i) % bloque.length];
  }
  return bitsExtraidos;
}

/**
 * Calcula el desplazamiento de rotación estructural global basado en la semilla
 */
function calcularRotacionGlobal(semilla, cantidadBloques) {
  if (cantidadBloques <= 1) return 0;
  let suma = 0;
  for (let i = 0; i < semilla.length; i++) {
    suma += parseInt(semilla[i], 10) || 0;
  }
  return suma % cantidadBloques;
}

/**
 * Rotación circular de un arreglo
 */
function rotarArreglo(arr, k) {
  const n = arr.length;
  if (n === 0) return arr;
  const shift = ((k % n) + n) % n;
  return arr.slice(n - shift).concat(arr.slice(0, n - shift));
}

/**
 * Cifra un texto usando C3BD
 * @returns {string} Cadena de bloques binarios separados por coma
 */
function encryptC3BD(texto, claveObj, ctx) {
  const bits = claveObj.bits || 32;
  const perm = claveObj.perm;
  const semilla = derivarSemilla(claveObj.semilla, ctx);
  const semillaMac = derivarSemilla(claveObj.semillaMac, ctx);

  // Normalizamos a mayúsculas y preservamos Ñ, letras, números y espacios
  const limpio = texto
    .toUpperCase()
    .normalize("NFD")
    .replace(/[\u0300-\u0302\u0304-\u036f]/g, "") // Quita tildes pero conserva Ñ
    .replace(/N\u0303/g, "Ñ");

  const bloques = [];
  const modTexto = 28; // 1..27 letras + 0/28 reservado para espacio

  for (let i = 0; i < limpio.length; i++) {
    const ch = limpio[i];
    const d = parseInt(semilla[i % semilla.length], 10) || 0;

    let bitCero = "0";
    let valorFinal = 0;

    if (ch === " ") {
      bitCero = "0";
      valorFinal = 28 + d; // Marcador claro para espacio desplazado
    } else if (ch >= "0" && ch <= "9") {
      bitCero = "1";
      valorFinal = parseInt(ch, 10) + d;
    } else if (MAPA_LETRA_A_NUM[ch]) {
      bitCero = "0";
      valorFinal = MAPA_LETRA_A_NUM[ch] + d;
    } else {
      // Otros símbolos: se guardan con bitCero = 1 y código Unicode desplazado
      bitCero = "1";
      valorFinal = 100 + ch.charCodeAt(0) + d;
    }

    const bloqueBin = bitCero + aBinario(valorFinal, bits);
    const bloquePerm = permutarBits(bloqueBin, perm, d + i);
    bloques.push(bloquePerm);
  }

  if (bloques.length === 0) return "";

  // Anexar bloque MAC al final
  const mac = calcularBloqueMAC(bloques, semillaMac, bits);
  bloques.push(mac);

  // Rotación estructural final guiada por la semilla
  const rot = calcularRotacionGlobal(semilla, bloques.length);
  const bloquesRotados = rotarArreglo(bloques, rot);

  return bloquesRotados.join(",");
}

/**
 * Descifra un criptograma C3BD y valida el bloque MAC
 * @returns {{ texto: string, macValido: boolean }}
 */
function decryptC3BD(criptograma, claveObj, ctx) {
  const bits = claveObj.bits || 32;
  const perm = claveObj.perm;
  const semilla = derivarSemilla(claveObj.semilla, ctx);
  const semillaMac = derivarSemilla(claveObj.semillaMac, ctx);

  const bloquesRotados = criptograma.split(",").filter(Boolean);
  if (bloquesRotados.length < 2) {
    throw new Error("El mensaje cifrado está vacío o incompleto.");
  }

  // Revertir rotación estructural global
  const rot = calcularRotacionGlobal(semilla, bloquesRotados.length);
  const bloques = rotarArreglo(bloquesRotados, -rot);

  // Extraer y verificar bloque MAC
  const macRecibido = bloques.pop();
  const macEsperado = calcularBloqueMAC(bloques, semillaMac, bits);
  const macValido = macRecibido === macEsperado;

  let resultado = "";
  for (let i = 0; i < bloques.length; i++) {
    const d = parseInt(semilla[i % semilla.length], 10) || 0;
    const bloqueBin = desPermutarBits(bloques[i], perm, d + i);
    const bitCero = bloqueBin[0];
    const valorConSemilla = parseInt(bloqueBin.slice(1), 2);
    const valorOrig = valorConSemilla - d;

    if (bitCero === "0") {
      if (valorOrig === 28) {
        resultado += " ";
      } else if (valorOrig >= 1 && valorOrig <= 27) {
        resultado += C3BD_ALFABETO[valorOrig] || "";
      } else {
        resultado += "?";
      }
    } else {
      if (valorOrig >= 0 && valorOrig <= 9) {
        resultado += valorOrig.toString();
      } else if (valorOrig >= 100) {
        resultado += String.fromCharCode(valorOrig - 100);
      } else {
        resultado += "?";
      }
    }
  }

  return { texto: resultado, macValido };
}