import argparse
import asyncio
import base64
import hashlib
import json
import logging
import urllib.error
import urllib.request
from collections import defaultdict
from decimal import Decimal

log = logging.getLogger("signet-electrum")


class RpcError(Exception):
    pass


class Rpc:
    def __init__(self, url, user, password):
        self.url = url
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()

    def __call__(self, method, *params):
        body = json.dumps({"jsonrpc": "1.0", "id": "e", "method": method, "params": list(params)}).encode()
        req = urllib.request.Request(self.url, data=body, headers={"Authorization": self.auth, "Content-Type": "application/json"})
        try:
            raw = urllib.request.urlopen(req, timeout=60).read()
        except urllib.error.HTTPError as e:
            raw = e.read()
        res = json.loads(raw, parse_float=Decimal)
        if res.get("error"):
            raise RpcError(res["error"].get("message", str(res["error"])))
        return res["result"]


def dsha(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def scripthash(spk_hex):
    return hashlib.sha256(bytes.fromhex(spk_hex)).digest()[::-1].hex()


def sats(btc):
    return int((Decimal(btc) * 100_000_000).to_integral_value())


def merkle_branch(txids, pos):
    level = [bytes.fromhex(t)[::-1] for t in txids]
    branch = []
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        branch.append(level[pos ^ 1][::-1].hex())
        level = [dsha(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
        pos //= 2
    return branch


class Index:
    def __init__(self, rpc):
        self.rpc = rpc
        self.reset()

    def reset(self):
        self.headers = []
        self.hashes = []
        self.block_txids = []
        self.hist = defaultdict(list)
        self.utxo = {}
        self.mempool_ids = None
        self.mempool_txs = {}
        self.mhist = defaultdict(list)
        self.mutxo = {}
        self.mspent = set()
        self.mfee = {}
        self.mheight = {}

    def tip(self):
        return len(self.headers) - 1

    def prevout(self, txid, vout):
        u = self.utxo.get((txid, vout)) or self.mutxo.get((txid, vout))
        if u:
            return u
        tx = self.rpc("getrawtransaction", txid, True)
        o = tx["vout"][vout]
        return scripthash(o["scriptPubKey"]["hex"]), sats(o["value"]), None

    def add_block(self, height):
        bh = self.rpc("getblockhash", height)
        blk = self.rpc("getblock", bh, 2)
        self.headers.append(self.rpc("getblockheader", bh, False))
        self.hashes.append(bh)
        self.block_txids.append([tx["txid"] for tx in blk["tx"]])
        for tx in blk["tx"]:
            txid = tx["txid"]
            touched = []
            for vin in tx["vin"]:
                if "coinbase" in vin:
                    continue
                key = (vin["txid"], vin["vout"])
                u = self.utxo.pop(key, None) or self.prevout(*key)
                touched.append(u[0])
            for o in tx["vout"]:
                sh = scripthash(o["scriptPubKey"]["hex"])
                self.utxo[(txid, o["n"])] = (sh, sats(o["value"]), height)
                touched.append(sh)
            for sh in dict.fromkeys(touched):
                self.hist[sh].append((txid, height))

    def sync_blocks(self):
        count = self.rpc("getblockcount")
        if self.hashes and self.rpc("getblockhash", self.tip()) != self.hashes[-1]:
            log.warning("reorg detected, rebuilding index")
            self.reset()
        changed = False
        while self.tip() < count:
            self.add_block(self.tip() + 1)
            changed = True
        return changed

    def sync_mempool(self, force):
        ids = set(self.rpc("getrawmempool"))
        if not force and ids == self.mempool_ids:
            return False
        self.mempool_ids = ids
        self.mempool_txs = {t: self.mempool_txs.get(t) or self.rpc("getrawtransaction", t, True) for t in ids}
        self.mhist = defaultdict(list)
        self.mutxo = {}
        self.mspent = set()
        self.mfee = {}
        self.mheight = {}
        for t, tx in self.mempool_txs.items():
            for o in tx["vout"]:
                self.mutxo[(t, o["n"])] = (scripthash(o["scriptPubKey"]["hex"]), sats(o["value"]), 0)
        for t, tx in self.mempool_txs.items():
            touched = []
            value_in = 0
            unconfirmed_parent = False
            for vin in tx["vin"]:
                key = (vin["txid"], vin["vout"])
                self.mspent.add(key)
                if vin["txid"] in self.mempool_txs:
                    unconfirmed_parent = True
                sh, value, _ = self.prevout(*key)
                value_in += value
                touched.append(sh)
            value_out = 0
            for o in tx["vout"]:
                value_out += sats(o["value"])
                touched.append(scripthash(o["scriptPubKey"]["hex"]))
            self.mfee[t] = value_in - value_out
            self.mheight[t] = -1 if unconfirmed_parent else 0
            for sh in dict.fromkeys(touched):
                self.mhist[sh].append(t)
        return True

    def history(self, sh):
        out = [{"tx_hash": t, "height": h} for t, h in self.hist.get(sh, [])]
        out += [{"tx_hash": t, "height": self.mheight[t], "fee": self.mfee[t]} for t in self.mhist.get(sh, [])]
        return out

    def status(self, sh):
        h = self.history(sh)
        if not h:
            return None
        return hashlib.sha256("".join(f"{e['tx_hash']}:{e['height']}:" for e in h).encode()).hexdigest()

    def unspent(self, sh):
        out = []
        for src in (self.utxo, self.mutxo):
            for (t, n), (s, v, h) in src.items():
                if s == sh and (t, n) not in self.mspent:
                    out.append({"tx_hash": t, "tx_pos": n, "height": h, "value": v})
        return out


class Server:
    def __init__(self, rpc, poll):
        self.rpc = rpc
        self.index = Index(rpc)
        self.poll = poll
        self.live = {}

    def header_notification(self):
        return {"hex": self.index.headers[-1], "height": self.index.tip()}

    def handle(self, session, method, params):
        ix = self.index
        if method == "server.version":
            return ["pqb-signet-electrum 0.1", "1.4"]
        if method in ("server.ping", "server.banner", "server.donation_address", "server.peers.subscribe"):
            return [] if method == "server.peers.subscribe" else None
        if method == "server.features":
            return {"genesis_hash": ix.hashes[0], "protocol_min": "1.4", "protocol_max": "1.4", "hash_function": "sha256", "pruning": None, "hosts": {}, "server_version": "pqb-signet-electrum 0.1"}
        if method == "blockchain.headers.subscribe":
            session["headers"] = True
            session["tip"] = ix.tip()
            return self.header_notification()
        if method == "blockchain.block.header":
            return ix.headers[params[0]]
        if method == "blockchain.block.headers":
            start, count = params[0], params[1]
            chunk = ix.headers[start:start + min(count, 2016)]
            return {"hex": "".join(chunk), "count": len(chunk), "max": 2016}
        if method == "blockchain.estimatefee":
            try:
                return self.rpc("estimatesmartfee", params[0]).get("feerate", Decimal("0.00001"))
            except RpcError:
                return Decimal("0.00001")
        if method == "blockchain.relayfee":
            return Decimal("0.00001")
        if method == "blockchain.scripthash.subscribe":
            st = ix.status(params[0])
            session["subs"][params[0]] = st
            return st
        if method == "blockchain.scripthash.unsubscribe":
            return session["subs"].pop(params[0], False) is not False
        if method == "blockchain.scripthash.get_history":
            return ix.history(params[0])
        if method == "blockchain.scripthash.listunspent":
            return ix.unspent(params[0])
        if method == "blockchain.scripthash.get_balance":
            u = ix.unspent(params[0])
            return {"confirmed": sum(e["value"] for e in u if e["height"] > 0), "unconfirmed": sum(e["value"] for e in u if e["height"] <= 0)}
        if method == "blockchain.transaction.get":
            return self.rpc("getrawtransaction", params[0], bool(params[1]) if len(params) > 1 else False)
        if method == "blockchain.transaction.broadcast":
            txid = self.rpc("sendrawtransaction", params[0])
            log.info("broadcast %s", txid)
            return txid
        if method == "blockchain.transaction.get_merkle":
            txid, height = params[0], params[1]
            txids = ix.block_txids[height]
            pos = txids.index(txid)
            return {"block_height": height, "pos": pos, "merkle": merkle_branch(txids, pos)}
        if method == "blockchain.transaction.id_from_pos":
            height, pos = params[0], params[1]
            txids = ix.block_txids[height]
            if len(params) > 2 and params[2]:
                return {"tx_hash": txids[pos], "merkle": merkle_branch(txids, pos)}
            return txids[pos]
        raise RpcError(f"unsupported method {method}")

    @staticmethod
    def encode(obj):
        return (json.dumps(obj, default=lambda d: float(d) if isinstance(d, Decimal) else str(d)) + "\n").encode()

    def answer(self, session, req):
        rid = req.get("id")
        method = req.get("method", "")
        try:
            result = self.handle(session, method, req.get("params") or [])
            return {"jsonrpc": "2.0", "id": rid, "result": result}
        except Exception as e:
            log.info("%s failed: %s", method, e)
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": 1, "message": str(e)}}

    async def client(self, reader, writer):
        peer = writer.get_extra_info("peername")
        session = {"writer": writer, "headers": False, "tip": -1, "subs": {}}
        self.live[id(session)] = session
        log.info("client connected %s", peer)
        try:
            while line := await reader.readline():
                line = line.strip()
                if not line:
                    continue
                try:
                    req = json.loads(line, parse_float=Decimal)
                except json.JSONDecodeError:
                    continue
                if isinstance(req, list):
                    writer.write(self.encode([self.answer(session, r) for r in req]))
                else:
                    log.debug("%s %s", req.get("method"), req.get("params"))
                    writer.write(self.encode(self.answer(session, req)))
                await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            self.live.pop(id(session), None)
            writer.close()
            log.info("client disconnected %s", peer)

    async def notify(self):
        for session in list(self.live.values()):
            w = session["writer"]
            try:
                if session["headers"] and session["tip"] != self.index.tip():
                    session["tip"] = self.index.tip()
                    w.write(self.encode({"jsonrpc": "2.0", "method": "blockchain.headers.subscribe", "params": [self.header_notification()]}))
                for sh, last in list(session["subs"].items()):
                    st = self.index.status(sh)
                    if st != last:
                        session["subs"][sh] = st
                        w.write(self.encode({"jsonrpc": "2.0", "method": "blockchain.scripthash.subscribe", "params": [sh, st]}))
                await w.drain()
            except ConnectionError:
                pass

    async def poller(self):
        while True:
            try:
                blocks = self.index.sync_blocks()
                mem = self.index.sync_mempool(blocks)
                if blocks:
                    log.info("tip %d %s", self.index.tip(), self.index.hashes[-1])
                if blocks or mem:
                    await self.notify()
            except Exception as e:
                log.warning("poll failed: %s", e)
            await asyncio.sleep(self.poll)

    async def run(self, host, port):
        self.index.sync_blocks()
        self.index.sync_mempool(True)
        log.info("indexed %d blocks, genesis %s", self.index.tip() + 1, self.index.hashes[0])
        srv = await asyncio.start_server(self.client, host, port)
        log.info("listening on %s:%d", host, port)
        async with srv:
            await asyncio.gather(srv.serve_forever(), self.poller())


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--rpc", default="http://127.0.0.1:38332")
    p.add_argument("--rpcuser", default="u")
    p.add_argument("--rpcpassword", default="p")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=50001)
    p.add_argument("--poll", type=float, default=1.0)
    p.add_argument("-v", action="store_true")
    a = p.parse_args()
    logging.basicConfig(level=logging.DEBUG if a.v else logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    asyncio.run(Server(Rpc(a.rpc, a.rpcuser, a.rpcpassword), a.poll).run(a.host, a.port))


if __name__ == "__main__":
    main()
