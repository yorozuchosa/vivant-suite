/**
 * vivant-browser.js — Pure client-side `.vivant` / LSB Stego PNG / MemoKey decoder
 * Byte-exact port of vivant/memokey.py, vivant/stego.py, vivant/crypto_core.py, vivant/container.py.
 * Runs 100% locally in the browser (zero network transmission of keys or files).
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.VivantBrowser = factory();
  }
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const TEXT_ENC = new TextEncoder();
  const TEXT_DEC = new TextDecoder("utf-8");

  // Exact 256-word vocabulary from vivant/memokey.py (0x00..0xFF)
  const SHOPPING_VOCABULARY = [
    // 0x00 - 0x0F
    "たまねぎ", "じゃがいも", "にんじん", "キャベツ",
    "レタス", "トマト", "きゅうり", "なす",
    "ピーマン", "ほうれん草", "小松菜", "もやし",
    "大根", "白菜", "長ねぎ", "ブロッコリー",
    // 0x10 - 0x1F
    "かぼちゃ", "さつまいも", "ごぼう", "れんこん",
    "ニラ", "チンゲン菜", "アスパラ", "オクラ",
    "みょうが", "しょうが", "にんにく", "大葉",
    "しめじ", "えのき", "まいたけ", "しいたけ",
    // 0x20 - 0x2F
    "りんご", "バナナ", "みかん", "いちご",
    "ぶどう", "キウイ", "オレンジ", "グレープフルーツ",
    "レモン", "梨", "桃", "パイナップル",
    "メロン", "スイカ", "ブルーベリー", "アボカド",
    // 0x30 - 0x3F
    "鶏もも肉", "鶏むね肉", "ささみ", "手羽元",
    "豚ロース", "豚バラ肉", "豚こま切れ", "合いびき肉",
    "牛切り落とし", "牛ステーキ肉", "ベーコン", "ロースハム",
    "ウインナー", "ソーセージ", "羊肉", "生ハム",
    // 0x40 - 0x4F
    "塩鮭", "さば切り身", "あじ干物", "さんま",
    "ぶり切り身", "たら切り身", "まぐろ刺身", "サーモン刺身",
    "むきえび", "いか", "たこ", "あさり",
    "しらす干し", "ちくわ", "かまぼこ", "かにかま",
    // 0x50 - 0x5F
    "たまご", "牛乳", "チーズ", "豆乳",
    "ヨーグルト", "飲むヨーグルト", "バター", "ごま塩",
    "スライスチーズ", "ピザ用チーズ", "クリームチーズ", "生クリーム",
    "木綿豆腐", "絹ごし豆腐", "油揚げ", "納豆",
    // 0x60 - 0x6F
    "お米", "もち米", "食パン", "ロールパン",
    "フランスパン", "クロワッサン", "ベーグル", "うどん",
    "そば", "焼きそば麺", "ラーメン", "そうめん",
    "スパゲッティ", "マカロニ", "お好み焼き粉", "ホットケーキミックス",
    // 0x70 - 0x7F
    "しょうゆ", "みそ", "料理酒", "みりん",
    "穀物酢", "砂糖", "食塩", "こしょう",
    "サラダ油", "ごま油", "オリーブオイル", "マヨネーズ",
    "ケチャップ", "中濃ソース", "とんかつソース", "オイスターソース",
    // 0x80 - 0x8F
    "めんつゆ", "ポン酢", "白だし", "焼肉のたれ",
    "ドレッシング", "鶏がらスープ", "コンソメ", "ほんだし",
    "カレールウ", "シチュールウ", "ハヤシルウ", "わさび",
    "からし", "七味唐辛子", "一味唐辛子", "ラー油",
    // 0x90 - 0x9F
    "焼き海苔", "味付け海苔", "わかめ", "ひじき",
    "切り干し大根", "かつお節", "いりごま", "パン粉",
    "薄力粉", "片栗粉", "ツナ缶", "さば缶",
    "コーン缶", "トマト缶", "レトルトカレー", "カップ麺",
    // 0xA0 - 0xAF
    "冷凍餃子", "冷凍チャーハン", "冷凍うどん", "冷凍ブロッコリー",
    "冷凍枝豆", "冷凍唐揚げ", "冷凍コロッケ", "冷凍たこ焼き",
    "冷凍焼売", "冷凍ピザ", "ポテトサラダ", "きんぴらごぼう",
    "ひじき煮", "メンチカツ", "アジフライ", "だし巻き卵",
    // 0xB0 - 0xBF
    "ミネラルウォーター", "炭酸水", "緑茶", "麦茶",
    "烏龍茶", "ほうじ茶", "紅茶", "コーヒー豆",
    "インスタントコーヒー", "ココア", "オレンジジュース", "りんごジュース",
    "野菜ジュース", "スポーツドリンク", "缶ビール", "チューハイ",
    // 0xC0 - 0xCF
    "ポテトチップス", "チョコレート", "クッキー", "ビスケット",
    "おせんべい", "おかき", "グミ", "キャンディ",
    "キャラメル", "ナッツ", "アーモンド", "カステラ",
    "プリン", "ゼリー", "シュークリーム", "アイスクリーム",
    // 0xD0 - 0xDF
    "いちごジャム", "小豆", "はちみつ", "メープルシロップ",
    "シリアル", "グラノーラ", "オートミール", "ふりかけ",
    "お茶漬けの素", "梅干し", "たくあん", "キムチ",
    "らっきょう", "福神漬け", "紅しょうが", "まんじゅう",
    // 0xE0 - 0xEF
    "ティッシュ", "トイレットペーパー", "キッチンペーパー", "ウェットティッシュ",
    "食品用ラップ", "アルミホイル", "クッキングシート", "フリーザーバッグ",
    "ゴミ袋", "水切りネット", "食器用洗剤", "スポンジ",
    "漂白剤", "洗濯洗剤", "柔軟剤", "ハンドソープ",
    // 0xF0 - 0xFF
    "シャンプー", "リンス", "ボディソープ", "洗顔フォーム",
    "歯ブラシ", "歯磨き粉", "綿棒", "絆創膏",
    "マスク", "消臭スプレー", "乾電池", "電球",
    "付箋", "ボールペン", "輪ゴム", "ガムテープ",
  ];

  const WORD_TO_BYTE = new Map();
  SHOPPING_VOCABULARY.forEach((w, i) => WORD_TO_BYTE.set(w, i));

  // ---------------------------------------------------------------------------
  // Utilities (CRC32, SHA-256, Zlib Inflate, Hex)
  // ---------------------------------------------------------------------------
  const CRC_TABLE = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    CRC_TABLE[n] = c >>> 0;
  }

  function crc32(bytes) {
    let c = 0xffffffff;
    for (let i = 0; i < bytes.length; i++) {
      c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
    }
    return (c ^ 0xffffffff) >>> 0;
  }

  function concatBytes(...arrays) {
    let total = 0;
    for (const a of arrays) total += a.length;
    const out = new Uint8Array(total);
    let offset = 0;
    for (const a of arrays) {
      out.set(a, offset);
      offset += a.length;
    }
    return out;
  }

  function bytesToHex(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i++) {
      s += bytes[i].toString(16).padStart(2, "0");
    }
    return s;
  }

  function hexToBytes(hex) {
    const clean = hex.replace(/[\s:-]/g, "");
    if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
      throw new Error("16進数文字列の形式が正しくありません");
    }
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function getWebCrypto() {
    if (typeof globalThis !== "undefined" && globalThis.crypto && globalThis.crypto.subtle) {
      return globalThis.crypto;
    }
    if (typeof require === "function") {
      return require("crypto").webcrypto;
    }
    throw new Error("WebCrypto API が利用できません");
  }

  async function sha256(bytes) {
    const wc = getWebCrypto();
    const buf = await wc.subtle.digest("SHA-256", bytes);
    return new Uint8Array(buf);
  }

  async function zlibInflate(bytes) {
    if (typeof DecompressionStream !== "undefined") {
      const ds = new DecompressionStream("deflate");
      const writer = ds.writable.getWriter();
      const writePromise = writer.write(bytes).then(() => writer.close());
      const reader = ds.readable.getReader();
      const chunks = [];
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        chunks.push(value);
        total += value.length;
      }
      await writePromise;
      const out = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        out.set(c, off);
        off += c.length;
      }
      return out;
    }
    if (typeof require === "function") {
      const zlib = require("zlib");
      return new Uint8Array(zlib.inflateSync(Buffer.from(bytes)));
    }
    throw new Error("このブラウザは DecompressionStream に対応していません");
  }

  // ---------------------------------------------------------------------------
  // 1. MemoKey (買い物メモ ⇔ バイト列 + 2バイトSHA-256チェックサム)
  // ---------------------------------------------------------------------------
  const MEMO_DOMAIN = TEXT_ENC.encode("vivant-memokey-v1");
  const BULLET_RE = /^[\s・･\-*□■☐☑✓✔○●①-⑳0-9.)）]+/;

  function extractMemoTokens(memoText) {
    const tokens = [];
    // Support newline, slash, comma, or whitespace separated input smoothly
    const rawLines = memoText.split(/\r?\n/);
    for (const rawLine of rawLines) {
      const s = rawLine.trim();
      if (!s) continue;
      if ((s.startsWith("【") && s.endsWith("】")) || s.startsWith("#") || s.startsWith("//")) continue;
      // Split inline separators like "もち米 / 小豆 / ごま塩" or "もち米、小豆"
      const parts = s.split(/[\/／,、　\s]+/);
      for (const part of parts) {
        let cleaned = part.replace(BULLET_RE, "").trim();
        if (!cleaned) continue;
        cleaned = cleaned.split(/[(（\[【:：]/)[0].trim();
        if (cleaned) tokens.push(cleaned);
      }
    }
    return tokens;
  }

  async function encodeToMemo(bytes, title = "") {
    if (!bytes || bytes.length === 0) throw new Error("空のバイト列は変換できません");
    const ck = (await sha256(concatBytes(MEMO_DOMAIN, bytes))).slice(0, 2);
    const payload = concatBytes(bytes, ck);
    const lines = [];
    if (title) lines.push(title);
    for (let i = 0; i < payload.length; i++) {
      lines.push("・" + SHOPPING_VOCABULARY[payload[i]]);
    }
    return lines.join("\n");
  }

  async function decodeFromMemo(memoText) {
    const tokens = extractMemoTokens(memoText);
    const unknown = [];
    const bytes = [];
    for (const tok of tokens) {
      if (WORD_TO_BYTE.has(tok)) {
        bytes.push(WORD_TO_BYTE.get(tok));
      } else {
        unknown.push(tok);
      }
    }
    if (unknown.length > 0) {
      const err = new Error(`辞書外の品目が含まれています: ${unknown.slice(0, 5).join(", ")}`);
      err.code = "MEMO_UNKNOWN";
      throw err;
    }
    if (bytes.length <= 2) {
      const err = new Error("買い物メモが短すぎます（本体＋確認用2品目が必要です）");
      err.code = "MEMO_SHORT";
      throw err;
    }
    const data = new Uint8Array(bytes.slice(0, -2));
    const storedCk = bytes.slice(-2);
    const expectedCk = (await sha256(concatBytes(MEMO_DOMAIN, data))).slice(0, 2);
    if (storedCk[0] !== expectedCk[0] || storedCk[1] !== expectedCk[1]) {
      const err = new Error("間違い検知 // チェックサム不一致（品目の書き間違い・抜け・順番入れ替え）");
      err.code = "MEMO_CHECKSUM";
      throw err;
    }
    return data;
  }

  // ---------------------------------------------------------------------------
  // 2. Bit-Exact Pure-JS PNG Decoder (Zero ICC / Color Management Distortion)
  // ---------------------------------------------------------------------------
  function paethPredictor(a, b, c) {
    const p = a + b - c;
    const pa = Math.abs(p - a);
    const pb = Math.abs(p - b);
    const pc = Math.abs(p - c);
    if (pa <= pb && pa <= pc) return a;
    if (pb <= pc) return b;
    return c;
  }

  function isPngBytes(raw) {
    return (
      raw.length >= 8 &&
      raw[0] === 0x89 && raw[1] === 0x50 && raw[2] === 0x4e && raw[3] === 0x47 &&
      raw[4] === 0x0d && raw[5] === 0x0a && raw[6] === 0x1a && raw[7] === 0x0a
    );
  }

  async function decodePngRgb(raw) {
    if (!isPngBytes(raw)) throw new Error("有効なPNGファイルではありません");
    const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
    let pos = 8;
    let width = 0, height = 0, bitDepth = 0, colorType = 0, interlace = 0;
    const idatChunks = [];
    let iendEnd = raw.length;

    while (pos + 12 <= raw.length) {
      const len = dv.getUint32(pos, false);
      const type = String.fromCharCode(raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]);
      const dataStart = pos + 8;
      const chunkEnd = pos + 12 + len;
      if (chunkEnd > raw.length) throw new Error("PNGチャンクが破損しています");
      if (type === "IHDR") {
        width = dv.getUint32(dataStart, false);
        height = dv.getUint32(dataStart + 4, false);
        bitDepth = raw[dataStart + 8];
        colorType = raw[dataStart + 9];
        interlace = raw[dataStart + 12];
      } else if (type === "IDAT") {
        idatChunks.push(raw.subarray(dataStart, dataStart + len));
      } else if (type === "IEND") {
        iendEnd = chunkEnd;
        break;
      }
      pos = chunkEnd;
    }

    if (bitDepth !== 8 || (colorType !== 2 && colorType !== 6) || interlace !== 0) {
      throw new Error(`未対応のPNG形式です (bitDepth=${bitDepth}, colorType=${colorType}, interlace=${interlace})`);
    }
    const bpp = colorType === 6 ? 4 : 3;
    const stride = width * bpp;
    const inflated = await zlibInflate(concatBytes(...idatChunks));
    if (inflated.length < height * (1 + stride)) {
      throw new Error("PNG画像データの展開サイズが不足しています");
    }

    const rgb = new Uint8Array(width * height * 3);
    const prevRow = new Uint8Array(stride);
    const currRow = new Uint8Array(stride);

    let inPos = 0;
    let outPos = 0;
    for (let y = 0; y < height; y++) {
      const filterType = inflated[inPos++];
      for (let x = 0; x < stride; x++) {
        const rawByte = inflated[inPos++];
        const a = x >= bpp ? currRow[x - bpp] : 0;
        const b = prevRow[x];
        const c = x >= bpp ? prevRow[x - bpp] : 0;
        let val;
        if (filterType === 0) val = rawByte;
        else if (filterType === 1) val = (rawByte + a) & 0xff;
        else if (filterType === 2) val = (rawByte + b) & 0xff;
        else if (filterType === 3) val = (rawByte + ((a + b) >>> 1)) & 0xff;
        else if (filterType === 4) val = (rawByte + paethPredictor(a, b, c)) & 0xff;
        else throw new Error(`未対応のPNGフィルタ: ${filterType}`);
        currRow[x] = val;
      }
      if (bpp === 3) {
        rgb.set(currRow, outPos);
        outPos += stride;
      } else {
        for (let px = 0; px < width; px++) {
          const s = px * 4;
          rgb[outPos++] = currRow[s];
          rgb[outPos++] = currRow[s + 1];
          rgb[outPos++] = currRow[s + 2];
        }
      }
      prevRow.set(currRow);
    }

    return { width, height, rgb, iendEnd };
  }

  // ---------------------------------------------------------------------------
  // 3. Exact CPython MT19937 Random(big_int).shuffle(indices)
  // ---------------------------------------------------------------------------
  class PythonMT19937 {
    constructor(seedBytesBigEndian) {
      this.mt = new Uint32Array(624);
      this.index = 624;
      // Convert 32-byte big-endian digest into little-endian uint32 word array (exact CPython _PyLong_AsByteArray)
      const words = [];
      for (let end = seedBytesBigEndian.length; end > 0; end -= 4) {
        const start = Math.max(0, end - 4);
        let w = 0;
        for (let i = start; i < end; i++) {
          w = ((w << 8) | seedBytesBigEndian[i]) >>> 0;
        }
        words.push(w);
      }
      while (words.length > 1 && words[words.length - 1] === 0) words.pop();
      this._initByArray(words);
    }

    _initGenrand(s) {
      this.mt[0] = s >>> 0;
      for (let i = 1; i < 624; i++) {
        const prev = this.mt[i - 1] ^ (this.mt[i - 1] >>> 30);
        this.mt[i] = (Math.imul(1812433253, prev) + i) >>> 0;
      }
      this.index = 624;
    }

    _initByArray(initKey) {
      this._initGenrand(19650218);
      let i = 1, j = 0;
      let k = 624 > initKey.length ? 624 : initKey.length;
      for (; k > 0; k--) {
        const prev = this.mt[i - 1] ^ (this.mt[i - 1] >>> 30);
        this.mt[i] = ((this.mt[i] ^ Math.imul(prev, 1664525)) + initKey[j] + j) >>> 0;
        i++;
        j++;
        if (i >= 624) {
          this.mt[0] = this.mt[623];
          i = 1;
        }
        if (j >= initKey.length) j = 0;
      }
      for (k = 623; k > 0; k--) {
        const prev = this.mt[i - 1] ^ (this.mt[i - 1] >>> 30);
        this.mt[i] = ((this.mt[i] ^ Math.imul(prev, 1566083941)) - i) >>> 0;
        i++;
        if (i >= 624) {
          this.mt[0] = this.mt[623];
          i = 1;
        }
      }
      this.mt[0] = 0x80000000;
    }

    genrandUint32() {
      let y;
      if (this.index >= 624) {
        const mt = this.mt;
        for (let kk = 0; kk < 227; kk++) {
          y = (mt[kk] & 0x80000000) | (mt[kk + 1] & 0x7fffffff);
          mt[kk] = (mt[kk + 397] ^ (y >>> 1) ^ ((y & 1) ? 0x9908b0df : 0)) >>> 0;
        }
        for (let kk = 227; kk < 623; kk++) {
          y = (mt[kk] & 0x80000000) | (mt[kk + 1] & 0x7fffffff);
          mt[kk] = (mt[kk - 227] ^ (y >>> 1) ^ ((y & 1) ? 0x9908b0df : 0)) >>> 0;
        }
        y = (mt[623] & 0x80000000) | (mt[0] & 0x7fffffff);
        mt[623] = (mt[396] ^ (y >>> 1) ^ ((y & 1) ? 0x9908b0df : 0)) >>> 0;
        this.index = 0;
      }
      y = this.mt[this.index++];
      y ^= y >>> 11;
      y ^= (y << 7) & 0x9d2c5680;
      y ^= (y << 15) & 0xefc60000;
      y ^= y >>> 18;
      return y >>> 0;
    }

    getrandbits(k) {
      if (k <= 0) return 0;
      return this.genrandUint32() >>> (32 - k);
    }

    randbelow(n) {
      if (n <= 1) return 0;
      const k = 32 - Math.clz32(n);
      let r = this.getrandbits(k);
      while (r >= n) {
        r = this.getrandbits(k);
      }
      return r;
    }

    shuffleUint32(arr) {
      for (let i = arr.length - 1; i > 0; i--) {
        const j = this.randbelow(i + 1);
        const tmp = arr[i];
        arr[i] = arr[j];
        arr[j] = tmp;
      }
    }
  }

  async function extractLsbFromPngBytes(pngRaw, stegoKey = "", bitsPerChannel = 1, scatter = true) {
    const { width, height, rgb, iendEnd } = await decodePngRgb(pngRaw);
    const totalChannels = rgb.length;
    const order = new Uint32Array(totalChannels);
    for (let i = 0; i < totalChannels; i++) order[i] = i;

    if (scatter) {
      const seedDigest = await sha256(TEXT_ENC.encode(`vivant-lsb-v1:${width}x${height}:${stegoKey}`));
      const rng = new PythonMT19937(seedDigest);
      rng.shuffleUint32(order);
    }

    const bitMask = (1 << bitsPerChannel) - 1;
    const chunksPerByte = 8 / bitsPerChannel;
    const headerChunksCount = 8 * chunksPerByte;
    if (headerChunksCount > totalChannels) throw new Error("画像サイズが小さすぎます");

    function readBytes(startChunk, byteCount) {
      const out = new Uint8Array(byteCount);
      let c = startChunk;
      for (let b = 0; b < byteCount; b++) {
        let val = 0;
        for (let s = 0; s < chunksPerByte; s++) {
          val = (val << bitsPerChannel) | (rgb[order[c++]] & bitMask);
        }
        out[b] = val;
      }
      return out;
    }

    const maskedHeader = readBytes(0, 8);
    const hdrMask = (await sha256(TEXT_ENC.encode(`vivant-lsb-hdr-v1:${width}x${height}:${stegoKey}`))).slice(0, 8);
    const plainHeader = new Uint8Array(8);
    for (let i = 0; i < 8; i++) plainHeader[i] = maskedHeader[i] ^ hdrMask[i];

    const hdv = new DataView(plainHeader.buffer);
    const payloadLen = hdv.getUint32(0, false);
    const expectedCrc = hdv.getUint32(4, false);
    const maxBytes = Math.floor((totalChannels * bitsPerChannel) / 8) - 8;

    if (payloadLen > 0 && payloadLen <= maxBytes) {
      const payload = readBytes(headerChunksCount, payloadLen);
      const actualCrc = crc32(payload);
      if (actualCrc === expectedCrc) {
        return { method: "LSB", width, height, payload };
      }
    }

    // Fallback: check PNG Polyglot (data appended after IEND)
    if (iendEnd < pngRaw.length) {
      return { method: "POLYGLOT", width, height, payload: pngRaw.slice(iendEnd) };
    }

    throw new Error("LSBステガノグラフィの暗号データが見つかりません（JPEG再圧縮・リサイズされた画像では復号できません）");
  }

  // ---------------------------------------------------------------------------
  // 4. `.vivant` Container Decryptor (Argon2id + HKDF-SHA256 + AES-256-GCM)
  // ---------------------------------------------------------------------------
  const ENV_MASK_DOMAIN = TEXT_ENC.encode("vivant-stealth-envelope-v1");
  const HKDF_INFO_PW = TEXT_ENC.encode("vivant-v1-master-key:pw");

  async function unpackEnvelope(raw) {
    if (raw.length < 32) throw new Error(".vivant コンテナが短すぎます");
    const envNonce = raw.subarray(0, 16);
    const maskedBody = raw.subarray(16, 32);
    const mask = (await sha256(concatBytes(envNonce, ENV_MASK_DOMAIN))).slice(0, 16);
    const plain = new Uint8Array(16);
    for (let i = 0; i < 16; i++) plain[i] = maskedBody[i] ^ mask[i];

    const dv = new DataView(plain.buffer);
    const version = plain[0];
    const flags = plain[1];
    const maxAttempts = plain[2];
    const failCount = plain[3];
    const realLen = dv.getUint32(4, false);
    const decoyLen = dv.getUint32(8, false);
    const storedCrc = dv.getUint32(12, false);
    const expectedCrc = crc32(plain.subarray(0, 12));

    if (storedCrc !== expectedCrc || version !== 1) {
      throw new Error("無効または改ざんされた .vivant コンテナです");
    }
    if (32 + realLen + decoyLen > raw.length) {
      throw new Error(".vivant コンテナのデータ長が不正です");
    }

    const immutableAad = new Uint8Array(11);
    const adv = new DataView(immutableAad.buffer);
    immutableAad[0] = version;
    immutableAad[1] = flags;
    immutableAad[2] = maxAttempts;
    adv.setUint32(3, realLen, false);
    adv.setUint32(7, decoyLen, false);

    return {
      version,
      flags,
      hasDecoy: Boolean(flags & 0x01),
      requireUsb: Boolean(flags & 0x02),
      maxAttempts,
      failCount,
      realLen,
      decoyLen,
      immutableAad,
    };
  }

  async function deriveMasterKeyPw(password, salt, hashwasmLib) {
    const hw = hashwasmLib || (typeof hashwasm !== "undefined" ? hashwasm : null);
    if (!hw || !hw.argon2id) {
      throw new Error("Argon2id WASM ライブラリが読み込まれていません");
    }
    // Exact Argon2id parameters from vivant/crypto_core.py (ARGON2_STANDARD)
    const pwKey = await hw.argon2id({
      password: password,
      salt: salt,
      parallelism: 4,
      iterations: 3,
      memorySize: 65536, // 64 MiB
      hashLength: 32,
      outputType: "binary",
    });

    const wc = getWebCrypto();
    const baseKey = await wc.subtle.importKey("raw", pwKey, "HKDF", false, ["deriveKey"]);
    const aesKey = await wc.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: salt, info: HKDF_INFO_PW },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );
    pwKey.fill(0);
    return aesKey;
  }

  async function openStealthBlob(blob, password, aadPrefix, hashwasmLib) {
    if (blob.length < 16 + 12 + 16) throw new Error("暗号ブロブが短すぎます");
    const salt = blob.subarray(0, 16);
    const nonce = blob.subarray(16, 28);
    const ciphertext = blob.subarray(28);
    const aad = concatBytes(aadPrefix, salt, nonce);

    const aesKey = await deriveMasterKeyPw(password, salt, hashwasmLib);
    const wc = getWebCrypto();
    let plainBuf;
    try {
      plainBuf = await wc.subtle.decrypt(
        { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
        aesKey,
        ciphertext
      );
    } catch (_) {
      const err = new Error("復号失敗：パスワード不一致またはデータ改ざん (INVALID TAG)");
      err.code = "AUTH_FAILED";
      throw err;
    }

    const raw = new Uint8Array(plainBuf);
    if (raw.length < 16) throw new Error("内部フレームが短すぎます");
    const magic = String.fromCharCode(raw[0], raw[1], raw[2], raw[3]);
    const ver = raw[4];
    const typeCode = raw[5];
    const compressedFlag = raw[6];
    const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
    const metaLen = dv.getUint32(8, false);
    const dataLen = dv.getUint32(12, false);
    if (magic !== "VVNT" || ver !== 1) throw new Error("内部署名が一致しません");

    const metaStart = 16;
    const metaEnd = metaStart + metaLen;
    const dataEnd = metaEnd + dataLen;
    const meta = JSON.parse(TEXT_DEC.decode(raw.subarray(metaStart, metaEnd)));
    let payloadData = raw.subarray(metaEnd, dataEnd);
    if (compressedFlag === 1) {
      payloadData = await zlibInflate(payloadData);
    }
    const payloadType = typeCode === 1 ? "text" : typeCode === 2 ? "image" : "binary";
    return {
      data: payloadData,
      text: payloadType === "text" ? TEXT_DEC.decode(payloadData) : null,
      payloadType,
      filename: meta.filename || "secret.bin",
      metadata: meta,
    };
  }

  async function openVivantBytes(raw, password, hashwasmLib) {
    const env = await unpackEnvelope(raw);
    if (env.requireUsb) {
      throw new Error("このファイルは物理USBキー必須のため、Python版 vivant CLI で復号してください");
    }
    const realBlob = raw.subarray(32, 32 + env.realLen);
    const decoyBlob = raw.subarray(32 + env.realLen, 32 + env.realLen + env.decoyLen);

    try {
      const res = await openStealthBlob(realBlob, password, concatBytes(TEXT_ENC.encode("REAL:"), env.immutableAad), hashwasmLib);
      res.isDecoy = false;
      res.containerSize = raw.length;
      return res;
    } catch (e) {
      if (env.hasDecoy && decoyBlob.length > 0) {
        const dec = await openStealthBlob(decoyBlob, password, concatBytes(TEXT_ENC.encode("DECOY:"), env.immutableAad), hashwasmLib);
        dec.isDecoy = true;
        dec.containerSize = raw.length;
        return dec;
      }
      throw e;
    }
  }

  async function decodeMissionFile(fileBytes, memoOrPassword, options = {}) {
    const { isMemo = true, stegoKey = "", hashwasmLib = null, onProgress = null } = options;

    let password = memoOrPassword.trim();
    let derivedKeyHex = null;
    if (isMemo) {
      if (onProgress) onProgress("買い物メモ鍵のチェックサムを検証中...");
      const keyBytes = await decodeFromMemo(password);
      derivedKeyHex = bytesToHex(keyBytes);
      password = derivedKeyHex;
    }

    let containerBytes = fileBytes;
    let stegoInfo = null;
    if (isPngBytes(fileBytes)) {
      if (onProgress) onProgress("PNG画素の最下位ビット (LSB) から暗号コンテナを抽出中...");
      stegoInfo = await extractLsbFromPngBytes(fileBytes, stegoKey);
      containerBytes = stegoInfo.payload;
    }

    if (onProgress) onProgress("Argon2id (64 MiB) + AES-256-GCM で復号中...");
    const result = await openVivantBytes(containerBytes, password, hashwasmLib);
    return {
      ...result,
      derivedKeyHex,
      stegoInfo,
    };
  }

  return {
    SHOPPING_VOCABULARY,
    crc32,
    bytesToHex,
    hexToBytes,
    extractMemoTokens,
    encodeToMemo,
    decodeFromMemo,
    isPngBytes,
    decodePngRgb,
    extractLsbFromPngBytes,
    openVivantBytes,
    decodeMissionFile,
  };
});
