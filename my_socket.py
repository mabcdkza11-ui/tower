# my_socket.py
import ssl
import websocket
from threading import Thread, Lock, Event
import time
import json
from datetime import datetime, timedelta
import asyncio
import re
import traceback

class MySocket(websocket.WebSocketApp):
    def __init__(
        self,
        window,
        url,
        serveur_header,
        royaume,
        nom,
        mdp,
        filepath,
        intervalle,
        discord_channel=None,
        center_x=None,
        center_y=None,
        radius=None,
        # integration hooks (optional)
        app_ref=None,
        bot_loop=None,
        attack_enabled=False,
        lords=None,
        unit_id=216,
        attack_kid=0,
        attack_sx=None,
        attack_sy=None,
    ):
        super().__init__(url, on_open=self.on_open, on_message=self.on_message,
                         on_error=self.on_error, on_close=self.on_close)
        # basic config
        self.window = window
        self.serveur_header = serveur_header
        self.royaume = royaume
        self.nom = nom
        self.mdp = mdp
        self.filepath = filepath
        self.intervalle = intervalle
        self.discord_channel = discord_channel
        self.center_x = center_x
        self.center_y = center_y
        self.radius = radius

        # scan results / targets
        self.fortos = []      # temp results [x,y,checked_time,timedelta_remain]
        # targets as dicts: {"tx": int, "ty": int, "last_attacked": float|None}
        self.targets = []
        self.targets_lock = Lock()

        # freeze after attack (seconds). default 3 hours = 10800
        self.target_freeze_seconds = 3 * 60 * 60

        # additional explicit frozen targets mapping for quick checks:
        # key: (tx,ty) -> unlock_epoch (float). Automatically cleaned when expired.
        self.frozen_targets = {}
        self.frozen_targets_lock = Lock()

        # runtime state
        self.next_scan = ""
        self.last_x = -1
        self.last_y = -1
        self.last_request = -1
        self.nb_fail = 0

        # integration with external app or discord
        self.app_ref = app_ref
        self.bot_loop = bot_loop

        # attack config
        self.attack_enabled = attack_enabled
        self.lords = lords if lords is not None else [0]
        self.unit_id = unit_id
        self.attack_kid = attack_kid
        self.attack_sx = attack_sx
        self.attack_sy = attack_sy
        self.current_lord_index = 0
        # lords state: idle / out / waiting_confirm / frozen
        # each entry: {"status": ..., "tt": 0, "sent_time": None}
        # frozen is permanent until manual unfreeze
        self.lords_state = {lid: {"status": "idle", "tt": 0, "sent_time": None, "target": None} for lid in self.lords}
        self._attack_thread_started = False

        # Discord logging buffer to reduce spam and avoid rate-limits
        self._log_buffer = []
        self._log_lock = Lock()
        self._log_sender_thread = None
        self._stop_event = Event()
        if self.discord_channel:
            self._start_log_sender()

    # ---------------------------
    # utility / logging
    # ---------------------------
    def log(self, msg, to_discord=False):
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{ts}] {msg}"
        print(line)
        if to_discord and self.discord_channel:
            with self._log_lock:
                self._log_buffer.append(line)

    def _start_log_sender(self):
        if self._log_sender_thread and self._log_sender_thread.is_alive():
            return
        self._log_sender_thread = Thread(target=self._log_sender_loop, daemon=True)
        self._log_sender_thread.start()

    def _log_sender_loop(self):
        """
        Periodically send buffered logs to Discord in one message to avoid 429s.
        Sends every 30 seconds if there are entries.
        """
        while not self._stop_event.is_set():
            time.sleep(30)
            with self._log_lock:
                if not self._log_buffer:
                    continue
                chunk = "\n".join(self._log_buffer)
                self._log_buffer.clear()
            try:
                # Send as code block to keep messages compact
                coro = self.discord_channel.send(f"```\n{chunk}\n```")
                # schedule in bot loop if available, else run thread-safe
                if hasattr(self.discord_channel, "_state") and self.discord_channel._state.loop:
                    asyncio.run_coroutine_threadsafe(coro, self.discord_channel._state.loop)
                else:
                    # fallback: run in new thread (may fail)
                    Thread(target=lambda: asyncio.run(coro), daemon=True).start()
            except Exception as e:
                print("[MySocket] Error sending buffered logs to Discord:", e)

    # ---------------------------
    # WebSocket / scanning
    # ---------------------------
    def run_forever(self, *args, **kwargs):
        kwargs.setdefault("sslopt", {"cert_reqs": ssl.CERT_NONE})
        super().run_forever(*args, **kwargs)

    def on_open(self, ws):
        self.log("### socket connected ###")
        time.sleep(0.8)
        try:
            # original login messages retained
            self.send(f"""<msg t='sys'><body action='login' r='0'><login z='{self.serveur_header}'><nick><![CDATA[]]></nick><pword><![CDATA[1065004%fr%0]]></pword></login></body></msg>""")
            self.send(f"""%xt%{self.serveur_header}%lli%1%{{"CONM":175,"RTM":24,"ID":0,"PL":1,"NOM":"{self.nom}","PW":"{self.mdp}","LT":null,"LANG":"fr","DID":"0","AID":"1674256959939529708","KID":"","REF":"https://empire.goodgamestudios.com","GCI":"","SID":9,"PLFID":1}}%""")
        except Exception as e:
            self.log(f"failed to send login packets: {e}")

    def run(self):
        """
        main loop that periodically triggers scan_map runs
        """
        while True:
            Thread(target=self.start_scan_map, daemon=True).start()
            self.next_scan = (datetime.now() + timedelta(seconds=self.intervalle * 60)).strftime('%H:%M:%S')
            for i in range(self.intervalle):
                try:
                    self.send(f"""%xt%{self.serveur_header}%pin%1%<RoundHouseKick>%""")
                except websocket.WebSocketConnectionClosedException:
                    return
                for j in range(6):
                    # retry logic: if last_request stale, attempt to re-scan around last coords
                    if self.last_request != -1 and time.time() - self.last_request > 10:
                        self.nb_fail += 1
                        if self.nb_fail >= 3:
                            # fallback scan chunk
                            self.scan_map_cells(self.last_x // 13 + self.last_y // 1170,
                                                (self.last_y // 13 + 10) % 100)
                        else:
                            self.scan_map_cells(self.last_x, self.last_y)
                    time.sleep(10)

    def start_scan_map(self):
        try:
            if self.window:
                if hasattr(self.window, "scan_state_set"):
                    try:
                        self.window.scan_state_set(f"Scan de la carte en cours : 0%")
                    except Exception:
                        pass
        except Exception:
            pass
        self.scan_map_cells(0, 0)

    def scan_map_cells(self, x, y):
        self.last_x = x
        self.last_y = y
        self.last_request = int(time.time())
        self.nb_fail = 0
        try:
            for i in range(10 - y // 90):
                self.send(f"""%xt%{self.serveur_header}%gaa%1%{{"KID":{self.royaume},
                "AX1":{13 * x},"AY1":{13 * (y + i)},"AX2":{13 * x + 12},
                "AY2":{13 * (y + i) + 12}}}%""")
        except websocket.WebSocketClosedException as e:
            if self.window and hasattr(self.window, "scan_state_set"):
                try:
                    self.window.scan_state_set("Connexion perdue. Reconnexion en cours...")
                except Exception:
                    pass
            raise e

    def finish_scan_map(self):
        """
        Called when a full scan area finished: convert fortos -> targets,
        push to app_ref if present, send summary to Discord (buffered).
        """
        try:
            if self.window and hasattr(self.window, "scan_state_set"):
                try:
                    self.window.scan_state_set("Scan de la carte en cours : 100%")
                except Exception:
                    pass
        except Exception:
            pass

        self.last_x = -1
        self.last_y = -1
        self.last_request = -1
        self.nb_fail = 0

        added = 0
        with self.targets_lock:
            for f in self.fortos:
                x = f[0]; y = f[1]
                if self.center_x is not None and self.center_y is not None and self.radius is not None:
                    distance = ((x - self.center_x) ** 2 + (y - self.center_y) ** 2) ** 0.5
                    if distance > self.radius:
                        continue
                # avoid duplicates
                exists = any(t["tx"] == x and t["ty"] == y for t in self.targets)
                if not exists:
                    self.targets.append({"tx": x, "ty": y, "last_attacked": None})
                    added += 1

        # buffered discord summary
        if self.discord_channel:
            try:
                msg = f"Résultats du scan ({added} nouveaux) :\n"
                with self.targets_lock:
                    for t in self.targets:
                        msg += f"- {t['tx']}:{t['ty']}\n"
                # buffer to avoid rate limit
                with self._log_lock:
                    self._log_buffer.append(msg)
            except Exception as e:
                self.log(f"[MySocket] discord send error: {e}")

        # push to external app_ref if provided
        if added > 0 and self.app_ref is not None:
            def push_all():
                try:
                    with self.targets_lock:
                        for t in list(self.targets):
                            tx, ty = t["tx"], t["ty"]
                            try:
                                if hasattr(self.app_ref, "add_target"):
                                    self.app_ref.add_target(tx, ty)
                                elif hasattr(self.app_ref, "queue_target"):
                                    self.app_ref.queue_target(tx, ty)
                                else:
                                    # unknown interface
                                    break
                            except Exception as e:
                                self.log(f"[MySocket] failed to push target to app_ref: {e}")
                except Exception as e:
                    self.log(f"[MySocket] push_all error: {e}")

            if self.bot_loop is not None:
                try:
                    self.bot_loop.call_soon_threadsafe(push_all)
                except Exception:
                    Thread(target=push_all, daemon=True).start()
            else:
                Thread(target=push_all, daemon=True).start()

        # clear fortos but keep targets for app to consume
        self.fortos = []

        # start local attack loop if enabled
        if self.attack_enabled and not self._attack_thread_started:
            Thread(target=self.attack_loop, daemon=True).start()
            self._attack_thread_started = True

    # ---------------------------
    # targets API
    # ---------------------------
    def add_target(self, tx, ty):
        """External helper to add a target manually (used by /addtarget)."""
        with self.targets_lock:
            exists = any(t["tx"] == tx and t["ty"] == ty for t in self.targets)
            if not exists:
                self.targets.append({"tx": tx, "ty": ty, "last_attacked": None})
                self.log(f"Added manual target {tx},{ty}", to_discord=True)
                return True
        return False

    def _is_target_frozen(self, tx, ty):
        """Return True if the (tx,ty) is currently frozen (3h)"""
        with self.frozen_targets_lock:
            key = (tx, ty)
            if key in self.frozen_targets:
                unlock = self.frozen_targets[key]
                if time.time() >= unlock:
                    # expired -> remove
                    del self.frozen_targets[key]
                    return False
                return True
            return False

    def get_next_target(self):
        """
        Return and remove the next available (non-frozen) target.
        FIFO but skipping frozen items.
        """
        now = time.time()
        with self.targets_lock:
            # iterate copy-safe by index
            for idx, t in enumerate(self.targets):
                la = t.get("last_attacked")
                tx = t["tx"]; ty = t["ty"]
                # skip if explicitly frozen in frozen_targets
                if self._is_target_frozen(tx, ty):
                    continue
                # skip if last_attacked freeze not yet expired
                if la is None or (now - la) >= self.target_freeze_seconds:
                    target = self.targets.pop(idx)
                    return target["tx"], target["ty"]
        return None

    def requeue_target(self, tx, ty, freeze_timestamp=None):
        """
        Append a target back to the queue. If freeze_timestamp is set,
        the target will be considered attacked at that epoch time.
        Also mark explicit frozen_targets for target_freeze_seconds when freeze_timestamp provided.
        """
        with self.targets_lock:
            self.targets.append({"tx": tx, "ty": ty, "last_attacked": freeze_timestamp})
        if freeze_timestamp is not None:
            # add explicit frozen entry (unlock time = freeze_timestamp + freeze_seconds)
            with self.frozen_targets_lock:
                self.frozen_targets[(tx, ty)] = freeze_timestamp + self.target_freeze_seconds

    # ---------------------------
    # message handling (CRA / CAT / GAA)
    # ---------------------------
    def on_message(self, ws, message):
        try:
            try:
                message = message.decode('UTF-8')
            except Exception:
                message = str(message)

            # LLI success -> start run
            if message.startswith("%xt%lli%1%0%"):
                Thread(target=self.run, daemon=True).start()
                return

            # login failed
            if message.startswith("%xt%lli%1%") and message[10] != "0":
                if self.window and hasattr(self.window, "show_error"):
                    try:
                        self.window.show_error("Connexion échouée. Vérifiez vos identifiants.")
                    except Exception:
                        pass
                self.close()
                return

            # GAA scan results
            if message.startswith(f"%xt%gaa%1%0%"):
                try:
                    data = json.loads(message[12:-1])
                except Exception:
                    return
                # parse AI
                for castle in data.get("AI", []):
                    try:
                        if castle[0] == 2:
                            x, y = castle[1], castle[2]
                            if self.center_x is not None and self.center_y is not None and self.radius is not None:
                                distance = ((x - self.center_x) ** 2 + (y - self.center_y) ** 2) ** 0.5
                                if distance > self.radius:
                                    continue
                            self.fortos.append([x, y, datetime.now(), timedelta(seconds=castle[5])])
                    except Exception:
                        continue
                # chaining / progress
                if data.get("AI") and data["AI"][0][2] // 13 == 98:
                    if self.window and hasattr(self.window, "scan_state_set"):
                        try:
                            self.window.scan_state_set(f"Scan : {data['AI'][0][1] // 13 + 1}%")
                        except Exception:
                            pass
                    if data["AI"][0][1] // 13 == 98:
                        self.finish_scan_map()
                if data.get("AI") and (data["AI"][0][2] // 13) % 10 == 0 and (
                    data["AI"][0][1] // 13 != 98 or data["AI"][0][2] // 13 != 90
                ):
                    self.scan_map_cells(
                        data["AI"][0][1] // 13 + data["AI"][0][2] // 1170,
                        (data["AI"][0][2] // 13 + 10) % 100
                    )
                return

            # === CRA (server confirms attack launched) ===
            # NOTE: CRA here is considered strictly the server confirmation for an attack we sent.
            if "%xt%cra%" in message:
                try:
                    tt_match = re.search(r'"TT":(\d+)', message)
                    lid_match = re.search(r'"L":\{"ID":(\d+)', message)
                    if tt_match and lid_match:
                        tt = int(tt_match.group(1))
                        lid = int(lid_match.group(1))
                        self.log(f"CRA received -> LID={lid} TT={tt}s", to_discord=True)
                        if lid in self.lords_state and self.lords_state[lid]["status"] == "waiting_confirm":
                            # Clear awaiting confirm if present and mark as out (in the field)
                            self.lords_state[lid]["sent_time"] = None
                            self.lords_state[lid]["status"] = "out"
                            self.lords_state[lid]["tt"] = tt
                            # spawn a thread that sleeps TT seconds, then waits for CAT (CAT will mark idle)
                            Thread(target=self._sleep_then_wait_cat, args=(lid, tt), daemon=True).start()
                        elif lid in self.lords_state and self.lords_state[lid]["status"] == "out":
                            # This is a delayed CRA for a lord already out. Ignore.
                            pass
                        else:
                            self.log(f"Received unexpected CRA for LID={lid}", to_discord=True)
                except Exception:
                    self.log("[MySocket] Error parsing CRA", to_discord=True)
                return

            # === CAT (lord returned) ===
            # CAT is independent from CRA. If CAT arrives without CRA, treat it as return.
            if "%xt%cat%" in message:
                try:
                    lid_match = re.search(r'"L":\{"ID":(\d+)', message)
                    if lid_match:
                        lid = int(lid_match.group(1))
                        # try to parse TT robustly
                        tt_match = re.search(r'"TT":("?[\d.]+"?)', message)
                        if tt_match:
                            raw_tt = tt_match.group(1).replace('"', '')
                            try:
                                cat_tt = int(float(raw_tt))
                            except Exception:
                                cat_tt = 5
                        else:
                            cat_tt = 5

                        self.log(f"CAT received -> LID={lid} TT={cat_tt}s", to_discord=True)
                        if lid in self.lords_state:
                            # When server says CAT, we set idle immediately and clear tt
                            # Only set idle if not permanently frozen
                            if self.lords_state[lid].get("status") != "frozen":
                                self.lords_state[lid]["status"] = "idle"
                            self.lords_state[lid]["tt"] = 0
                            self.lords_state[lid]["sent_time"] = None
                            # Requeue the target if it was pending
                            with self.targets_lock:
                                for i, t in enumerate(self.targets):
                                    if self.lords_state[lid].get("target") == (t["tx"], t["ty"]):
                                        self.targets.pop(i)
                                        break
                                self.requeue_target(self.lords_state[lid]["target"][0], self.lords_state[lid]["target"][1], freeze_timestamp=time.time())
                                self.lords_state[lid]["target"] = None
                            
                        # continue attack flow after small delay
                        if self.attack_enabled:
                            Thread(target=self._after_cat_continue, args=(5,), daemon=True).start()
                except Exception:
                    self.log("[MySocket] Error parsing CAT", to_discord=True)
                return

            # other messages ignored (or can be extended)
        except Exception as e:
            print("[MySocket] Error in on_message:", e)
            traceback.print_exc()

    def _sleep_then_wait_cat(self, lid, tt):
        # sleep TT seconds (time until expected arrival). CAT will still be used as final marker.
        try:
            self.log(f"LID={lid} sleeping CRA TT={tt}s ...", to_discord=True)
            time.sleep(tt)
            self.log(f"LID={lid} finished CRA wait; now waiting for CAT message.", to_discord=True)
        except Exception as e:
            self.log(f"Error in _sleep_then_wait_cat: {e}")

    def _after_cat_continue(self, wait_seconds=5):
        time.sleep(wait_seconds)
        try:
            self.attack_with_next_lord()
        except Exception as e:
            self.log(f"error while continuing attacks: {e}", to_discord=True)

    # ---------------------------
    # Helper: watchdog to detect missing CRA confirmation (permanent freeze)
    # ---------------------------
    def _wait_for_cra_response(self, lid, timeout_seconds=30):
        """
        Wait for the server CRA confirmation for 'lid' after sending CRA.
        If no CRA arrives within timeout_seconds, freeze the lord permanently.
        The watchdog cancels if sent_time is cleared or status changed from waiting_confirm.
        """
        try:
            start = time.time()
            while time.time() - start < timeout_seconds:
                st = self.lords_state.get(lid)
                if st is None:
                    return
                # if sent_time cleared or status changed away from waiting_confirm, cancel watchdog
                if st.get("sent_time") is None:
                    self.log(f"LID={lid} Watchdog cancelled - CRA received.", to_discord=True)
                    return
                if st.get("status") != "waiting_confirm":
                    self.log(f"LID={lid} Watchdog cancelled - status changed.", to_discord=True)
                    return
                time.sleep(1)

            # Timeout reached: freeze this lord permanently
            if lid in self.lords_state:
                self.lords_state[lid]["status"] = "frozen"
                self.lords_state[lid]["sent_time"] = None
                self.log(f"⚠️ No CRA confirmation for LID={lid} after {timeout_seconds}s — lord permanently FROZEN.", to_discord=True)
                # We requeued the target earlier in attack_with_next_lord.
                tx, ty = self.lords_state[lid].get("target", (None, None))
                if tx and ty:
                    self.requeue_target(tx, ty)
                self.lords_state[lid]["target"] = None
        except Exception as e:
            self.log(f"Error in _wait_for_cra_response: {e}", to_discord=True)

    # ---------------------------
    # ATTACK METHODS
    # ---------------------------
    def attack_with_next_lord(self):
        next_item = self.get_next_target()
        if next_item is None:
            print("[MySocket] No targets available for attack.")
            return
        tx, ty = next_item
        if not self.lords:
            print("[MySocket] No lords configured.")
            return

        # find first idle lord (skip frozen / waiting_confirm / out)
        idle_lords = [lid for lid, st in self.lords_state.items() if st["status"] == "idle"]
        if not idle_lords:
            # if no idle lords, requeue and return
            self.requeue_target(tx, ty)
            return
        lid = idle_lords[0]

        sx = self.attack_sx if self.attack_sx is not None else 692
        sy = self.attack_sy if self.attack_sy is not None else 642

        # send ADI first
        try:
            adi_packet = f'%xt%{self.serveur_header}%adi%1%{{"SX":{sx},"SY":{sy},"TX":{tx},"TY":{ty},"KID":{self.attack_kid}}}%'
            self.send(adi_packet)
            print(f"[MySocket] (ADI) SX={sx},SY={sy} TX={tx},TY={ty} (LID={lid})")
        except Exception as e:
            print("[MySocket] failed to send ADI:", e)
            # if ADI failed, requeue target and return
            self.requeue_target(tx, ty)
            return

        time.sleep(1.5)

        u = self.unit_id
        payload = {
            "SX": sx, "SY": sy,
            "TX": tx, "TY": ty,
            "KID": self.attack_kid, "LID": lid,
            "WT": 0, "HBW": -1, "BPC": 0,
            "ATT": 0, "AV": 0, "LP": 0, "FC": 0,
            "PTT": 1, "SD": 0, "ICA": 0, "CD": 99,
            "A": [
                {
                    "L": {"T": [[614, 20], [-1, 0]], "U": [[u, 40], [-1, 0]]},
                    "R": {"T": [[-1, 0], [-1, 0]], "U": [[-1, 0], [-1, 0]]},
                    "M": {"T": [[-1, 0], [-1, 0], [-1, 0]], "U": [[-1, 0]] * 6},
                }
            ],
            "BKS": [], "AST": [-1, -1, -1],
            "RW": [[-1, 0]] * 8, "ASCT": 0,
        }

        try:
            # before sending CRA: mark waiting_confirm and set sent_time
            self.lords_state[lid]["status"] = "waiting_confirm"
            self.lords_state[lid]["sent_time"] = time.time()
            self.lords_state[lid]["target"] = (tx, ty)

            payload_json = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
            packet = f"%xt%{self.serveur_header}%cra%1%{payload_json}%"
            self.send(packet)
            print(f"[MySocket] (CRA) sent for LID={lid} -> target {tx},{ty}")

            # requeue the target with freeze timestamp to avoid immediate re-attack
            now = time.time()
            self.requeue_target(tx, ty, freeze_timestamp=now)

            # start watchdog to ensure we receive the server CRA confirmation for this lid
            Thread(target=self._wait_for_cra_response, args=(lid, 30), daemon=True).start()

            time.sleep(5)
        except Exception as e:
            print("[MySocket] failed to send CRA:", e)
            # clear sent_time so watchdog cancels and restore idle
            if lid in self.lords_state:
                self.lords_state[lid]["sent_time"] = None
                self.lords_state[lid]["status"] = "idle"
                tx_re, ty_re = self.lords_state[lid].get("target", (None, None))
                if tx_re and ty_re:
                    self.requeue_target(tx_re, ty_re)
                self.lords_state[lid]["target"] = None


    def attack_loop(self):
        """
        continuous loop that sends attacks while enabled
        """
        while self.attack_enabled:
            try:
                # send one attack per loop if there's an idle (non-frozen) lord
                idle_lords = [lid for lid, st in self.lords_state.items() if st["status"] == "idle"]
                if not idle_lords:
                    # nothing to do, small sleep
                    time.sleep(5)
                    continue

                # send attack using first idle lord
                self.attack_with_next_lord()
                # small delay to avoid spamming (and to reduce discord rate-limit risk)
                time.sleep(5)
            except Exception as e:
                self.log(f"[MySocket] Error in attack_loop: {e}", to_discord=True)
                time.sleep(5)

    # ---------------------------
    # WebSocket error / close handlers
    # ---------------------------
    def on_error(self, ws, error):
        self.log(f"### Error: {error}", to_discord=True)

    def on_close(self, ws, close_status_code, close_msg):
        self.log(f"### Socket disconnected ### code={close_status_code} msg={close_msg}", to_discord=True)