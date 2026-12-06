// webrtc-transport.mjs — KEYflower's LAN transport: a direct, full-duplex
// RTCPeerConnection datachannel between two browsers, with SERVERLESS signaling.
//
// Where the QR skin is one-directional (you show, they scan) and lossy, a WebRTC
// reliable+ordered datachannel moves a whole gzipped grain each way in one shot on
// a trusted LAN. The only thing a vanilla WebRTC flow normally needs a server for
// is swapping the SDP offer/answer; we don't run one. Instead each side gathers ICE
// to completion (non-trickle), so its FULL local description is a single ~1–4 KB
// blob, and the two blobs are swapped over the QR/paste surface the page already
// has. iceServers is empty: on a LAN the host candidates connect directly, no STUN.
//
// Security is unchanged from QR: this moves bytes, it doesn't bless them. The grain
// still carries its ML-DSA-87 signature and the page still forces the out-of-band
// fingerprint confirm before anything is derived. A datachannel is not an
// authenticated channel — a LAN peer could be anyone — so the confirm step is
// exactly as load-bearing here as over QR.
//
// gzip/gunzip are shared with the QR skins (wire-codec.mjs). Grain bytes move as
// binary datachannel messages, chunked under the 16 KB spec-safe message size and
// reassembled in order (the channel is reliable + ordered, so no sequencing needed).

import { gzip, gunzip } from "./wire-codec.mjs";

const CHUNK = 16 * 1024;                 // spec-safe max datachannel message
const HDR = "KFG:";                      // "a grain of N gzipped bytes follows"
const END = "KFE";                       // "that's all of it"

// base64 of a UTF-8 JSON string, for the compact signaling blob.
function packSignal(desc) {
  const json = JSON.stringify({ t: desc.type, s: desc.sdp });
  return btoa(unescape(encodeURIComponent(json)));
}
function unpackSignal(blob) {
  const json = decodeURIComponent(escape(atob(blob.trim())));
  const { t, s } = JSON.parse(json);
  if (t !== "offer" && t !== "answer") throw new Error("not a KEYflower WebRTC signal");
  return { type: t, sdp: s };
}

// Resolve once ICE gathering is done (with a safety cap so offline/VPN/virtual
// interfaces never hang the UI indefinitely), so localDescription holds every
// available candidate and one blob exchange suffices (no trickle, no server).
function iceComplete(pc, timeoutMs = 3500) {
  if (pc.iceGatheringState === "complete") return Promise.resolve();
  return new Promise((res) => {
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      pc.removeEventListener("icegatheringstatechange", check);
      res();
    };
    const check = () => { if (pc.iceGatheringState === "complete") finish(); };
    const timer = setTimeout(finish, timeoutMs);
    pc.addEventListener("icegatheringstatechange", check);
  });
}

// Shared peer wrapper. `initiator` creates the datachannel + the offer; the other
// side answers an offer and adopts the channel the initiator opened.
function makePeer(initiator) {
  const pc = new RTCPeerConnection({ iceServers: [] });
  const cb = { grain: null, open: null, state: null, error: null };
  let channel = null;

  // --- receive: collect binary chunks until END, then gunzip → JSON string ---
  let want = 0, got = [], gotLen = 0;
  function wire(ch) {
    channel = ch;
    ch.binaryType = "arraybuffer";
    ch.onopen = () => cb.open && cb.open();
    ch.onmessage = async (e) => {
      if (typeof e.data === "string") {
        if (e.data.startsWith(HDR)) { want = +e.data.slice(HDR.length) || 0; got = []; gotLen = 0; }
        else if (e.data === END) {
          try {
            const gz = new Uint8Array(gotLen);
            let o = 0; for (const c of got) { gz.set(c, o); o += c.length; }
            const json = new TextDecoder().decode(await gunzip(gz));
            cb.grain && cb.grain(json);
          } catch (err) { cb.error && cb.error(err); }
          finally { want = 0; got = []; gotLen = 0; }
        }
        return;
      }
      const u8 = new Uint8Array(e.data);
      got.push(u8); gotLen += u8.length;
    };
  }

  if (initiator) wire(pc.createDataChannel("kf", { ordered: true }));
  else pc.ondatachannel = (e) => wire(e.channel);

  pc.onconnectionstatechange = () => cb.state && cb.state(pc.connectionState);

  return {
    pc,
    get connectionState() { return pc.connectionState; },
    onGrain(fn) { cb.grain = fn; },
    onOpen(fn) { cb.open = fn; },
    onState(fn) { cb.state = fn; },
    onError(fn) { cb.error = fn; },

    // initiator: produce the offer blob to hand the peer.
    async offer() {
      if (!initiator) throw new Error("only the initiator makes an offer");
      await pc.setLocalDescription(await pc.createOffer());
      await iceComplete(pc);
      return packSignal(pc.localDescription);
    },
    // initiator: finish the handshake with the peer's answer blob.
    async accept(answerBlob) {
      await pc.setRemoteDescription(unpackSignal(answerBlob));
    },
    // responder: take the peer's offer blob, return the answer blob to hand back.
    async answer(offerBlob) {
      if (initiator) throw new Error("the initiator does not answer");
      await pc.setRemoteDescription(unpackSignal(offerBlob));
      await pc.setLocalDescription(await pc.createAnswer());
      await iceComplete(pc);
      return packSignal(pc.localDescription);
    },

    // send your grain JSON over the open channel (gzip + chunk under 16 KB).
    async sendGrain(jsonStr) {
      if (!channel || channel.readyState !== "open") throw new Error("datachannel not open");
      const gz = await gzip(new TextEncoder().encode(jsonStr));
      channel.send(`${HDR}${gz.length}`);
      for (let o = 0; o < gz.length; o += CHUNK) channel.send(gz.slice(o, o + CHUNK));
      channel.send(END);
    },
    close() { try { channel && channel.close(); } catch {} try { pc.close(); } catch {} },
  };
}

export function createOfferer() { return makePeer(true); }
export function createAnswerer() { return makePeer(false); }
