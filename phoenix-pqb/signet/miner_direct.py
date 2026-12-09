import argparse
import asyncio
import json
import logging
import time

from electrum_server import Rpc, RpcError

log = logging.getLogger("signet-miner-direct")


class Miner:
    def __init__(self, rpc, wallet, attempts):
        self.rpc = rpc
        self.wallet = wallet
        self.attempts = attempts
        self.lock = asyncio.Lock()

    def payout_address(self):
        wallet_rpc = Rpc(self.rpc.url.rstrip("/") + "/wallet/" + self.wallet, "", "")
        wallet_rpc.auth = self.rpc.auth
        return wallet_rpc("getnewaddress")

    def mine(self, raw_txs):
        address = self.payout_address()
        last = None
        for _ in range(self.attempts):
            try:
                return self.rpc("generateblock", address, raw_txs)["hash"]
            except RpcError as e:
                if "Failed to make block" not in str(e):
                    raise
                last = e
                time.sleep(0.2)
        raise RpcError(f"no block found after {self.attempts} attempts: {last}")

    async def submit(self, raw_txs):
        if not raw_txs or not all(isinstance(t, str) for t in raw_txs):
            raise RpcError("submit takes a list of raw transactions in hex")
        async with self.lock:
            block = await asyncio.to_thread(self.mine, raw_txs)
        height = self.rpc("getblock", block)["height"]
        txids = [self.rpc("decoderawtransaction", t)["txid"] for t in raw_txs]
        log.info("mined %s at %d with %s", block, height, ",".join(txids))
        return {"block": block, "height": height, "txids": txids}

    async def client(self, reader, writer):
        try:
            while line := await reader.readline():
                req = json.loads(line)
                try:
                    if req.get("method") != "submit":
                        raise RpcError(f"unsupported method {req.get('method')}")
                    res = {"id": req.get("id"), "result": await self.submit(req.get("params") or [])}
                except Exception as e:
                    log.info("submit failed: %s", e)
                    res = {"id": req.get("id"), "error": str(e)}
                writer.write((json.dumps(res) + "\n").encode())
                await writer.drain()
        except (ConnectionError, json.JSONDecodeError) as e:
            log.info("client dropped: %s", e)
        finally:
            writer.close()

    async def run(self, host, port):
        srv = await asyncio.start_server(self.client, host, port)
        log.info("miner-direct listening on %s:%d", host, port)
        async with srv:
            await srv.serve_forever()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--rpc", default="http://127.0.0.1:38332")
    p.add_argument("--rpcuser", default="u")
    p.add_argument("--rpcpassword", default="p")
    p.add_argument("--wallet", default="miner")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=50010)
    p.add_argument("--attempts", type=int, default=600)
    a = p.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    asyncio.run(Miner(Rpc(a.rpc, a.rpcuser, a.rpcpassword), a.wallet, a.attempts).run(a.host, a.port))


if __name__ == "__main__":
    main()
