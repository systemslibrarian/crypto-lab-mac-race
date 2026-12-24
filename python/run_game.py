#!/usr/bin/env python3
"""Run your forger against a MAC Race game, on your own computer.

    python run_game.py --list
    python run_game.py M2 starters/M2.py
    python run_game.py A6 my_attack.py --trials 500
    python run_game.py A6 solutions/A6.py --sound    # same attack, flaw removed

Your file defines `def attack(oracle) -> dict[...]`, exactly as in the browser lab.
The helpers (hex, xor, blocks, concat, equal, complement, fill) are already in
scope, as they are in the browser editor; you do not need to import them.

As on the page, your program runs in a separate Python process. It gets an
`oracle` with the exercise's methods and nothing else: the keys, the verifier
and the game stay in this process. Each game may take at most 4 seconds. The
first broken rule ends the game and the whole batch, even when your program
catches the error, and it is never counted as a loss.

Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
"""

import argparse
import json
import math
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

TIME_LIMIT = 4.0          # seconds per game, as on the page
START_LIMIT = 60.0        # seconds for the separate Python process to start
MAX_TRIALS = 10_000
ENTRY_POINTS = ("adversary", "forge", "recover", "predict", "build_input", "attack")


# ─── the separate process that runs your program ────────────────────────────

def child_main():
    """Run student programs, one game at a time, and talk to the game only through JSON lines."""
    import asyncio
    import inspect
    import io
    import traceback

    from labkit import helpers

    # Protocol lines use copies of the original stdin and stdout. Your print() goes to the
    # terminal (stderr), and input() reads nothing.
    link_in = os.fdopen(os.dup(0), "r", encoding="utf-8")
    link_out = os.fdopen(os.dup(1), "w", encoding="utf-8")
    os.dup2(2, 1)
    null = os.open(os.devnull, os.O_RDONLY)
    os.dup2(null, 0)
    sys.stdin = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    sys.stdout = sys.stderr

    def send(message):
        link_out.write(json.dumps(message) + "\n")
        link_out.flush()

    def receive():
        line = link_in.readline()
        if not line:
            raise SystemExit(0)
        return json.loads(line)

    safe_int = 2**53 - 1
    filename = "<your program>"

    class StudentError(Exception):
        """An error whose message is already written for the student."""

    def encode(value, depth=0):
        """The page's conversion: plain values only, bytes as hex."""
        if depth > 8:
            raise StudentError("Your result is nested too deeply (more than 8 levels).")
        if value is None or isinstance(value, bool):
            return bool(value) if value is not None else None
        if isinstance(value, str):
            return str.__str__(value)
        if isinstance(value, int):
            number = int.__int__(value)
            if abs(number) > safe_int:
                raise StudentError(f"The number {number} is too large to send; send bytes instead, e.g. value.to_bytes(16, 'big').")
            return number
        if isinstance(value, float):
            number = float.__float__(value)
            if not math.isfinite(number):
                raise StudentError("Numbers sent to the lab must be finite.")
            return number
        if isinstance(value, (bytes, bytearray, memoryview)):
            return {"__bytes__": bytes(memoryview(value)).hex()}
        if isinstance(value, (list, tuple)):
            return [encode(item, depth + 1) for item in value]
        if isinstance(value, dict):
            out = {}
            for key, item in value.items():
                if not isinstance(key, str) or key == "__bytes__":
                    raise StudentError(f"Dictionary keys must be plain strings, such as 'message' and 'tag'; got {key!r}.")
                out[str.__str__(key)] = encode(item, depth + 1)
            return out
        if inspect.isawaitable(value):
            raise StudentError("You passed or returned a coroutine. Oracle calls must be awaited: y = await oracle.f(m).")
        raise StudentError(f"The lab cannot send a value of type {type(value).__name__}. Use bytes, int, str, list or dict.")

    def decode(value):
        if isinstance(value, list):
            return [decode(item) for item in value]
        if isinstance(value, dict):
            if set(value) == {"__bytes__"}:
                return bytes.fromhex(value["__bytes__"])
            return {key: decode(item) for key, item in value.items()}
        return value

    def describe(error):
        if isinstance(error, StudentError):
            return str(error)[:500]
        line = None
        if isinstance(error, SyntaxError) and error.filename == filename:
            line = error.lineno
        else:
            for frame in reversed(traceback.extract_tb(error.__traceback__)):
                if frame.filename == filename:
                    line = frame.lineno
                    break
        text = f"{type(error).__name__}: {error}"
        if "coroutine" in str(error):
            text += " (an oracle call returns a coroutine: write y = await oracle.f(m))"
        return (f"Line {line}: {text}" if line is not None else text)[:500]

    def play_one(source, methods, pending_message):
        failures = []
        pending = set()

        def query(name, argument):
            try:
                send({"type": "query", "method": name, "argument": encode(argument)})
                reply = receive()
            except BaseException as error:
                failures.append(error)
                raise
            return decode(reply["value"])

        class Oracle:
            """Your view of the game: the exercise's oracle methods, and nothing else."""

            __slots__ = ()

            def __getattr__(self, name):
                if name not in methods:
                    raise AttributeError(f"The oracle has no method {name!r}. This game offers: {', '.join(methods)}.")
                return lambda *args: query(name, args[0] if len(args) == 1 else list(args))

            def __setattr__(self, name, value):
                raise AttributeError("The oracle is read-only.")

            def __dir__(self):
                return list(methods)

            def __repr__(self):
                return f"<oracle: {', '.join(methods)}>"

        class AsyncOracle(Oracle):
            __slots__ = ()

            def __getattr__(self, name):
                method = Oracle.__getattr__(self, name)

                def call(*args):
                    async def complete():
                        try:
                            return method(*args)
                        finally:
                            pending.discard(awaitable)

                    awaitable = complete()
                    pending.add(awaitable)
                    return awaitable

                return call

        try:
            namespace = {"__name__": "__student__"}
            namespace.update({name: getattr(helpers, name) for name in helpers.__all__})
            exec(compile(source, filename, "exec"), namespace)
            entry = next((name for name in ENTRY_POINTS if callable(namespace.get(name))), "attack")
            program = namespace.get(entry)
            if not callable(program):
                raise StudentError("Define the exercise's entry point, such as def adversary(oracle) -> int:, at the top level of your program.")
            oracle = AsyncOracle() if inspect.iscoroutinefunction(program) else Oracle()
            namespace["oracle"] = oracle
            result = program() if entry == "build_input" and not inspect.signature(program).parameters else program(oracle)
            if inspect.isawaitable(result):
                async def wait(awaitable):
                    return await awaitable
                result = asyncio.run(wait(result))
            if failures:
                raise failures[0]
            if pending:
                raise StudentError(pending_message)
            if result is None:
                raise StudentError(
                    "attack(oracle) finished without returning anything. End it with return, such as "
                    "return 1 for a guess or return {'message': m, 'tag': t} for a forgery. "
                    "Check that every path through your code reaches a return."
                )
            # As on the page, forge(oracle) may return the tuple (message, tag).
            if entry == "forge" and isinstance(result, tuple) and len(result) == 2:
                if not all(isinstance(value, bytes) for value in result):
                    raise StudentError("forge(oracle) must return tuple[bytes, bytes]: (message, tag).")
                result = {"message": result[0], "tag": result[1]}
            return {"type": "done", "ok": True, "result": encode(result)}
        except BaseException as error:  # SystemExit and KeyboardInterrupt end the game too
            return {"type": "done", "ok": False, "message": describe(error)}
        finally:
            for awaitable in tuple(pending):
                if inspect.getcoroutinestate(awaitable) == inspect.CORO_CREATED:
                    awaitable.close()

    send({"type": "ready"})
    while True:
        message = receive()
        if message.get("type") != "run":
            return
        send(play_one(message["source"], tuple(message["methods"]), message["pending_message"]))


# ─── this process: it holds every game ──────────────────────────────────────

class GameStopped(Exception):
    """A game ended as an error. The batch stops, and the game is not counted as a loss."""


def decode(value):
    """JSON from the program's process -> the values the page's game sees.

    On the page every number is a JavaScript number, so 7.0 and 7 are the same
    whole number; a fraction stays a fraction (and is refused where a whole
    number is needed).
    """
    if isinstance(value, list):
        return [decode(item) for item in value]
    if isinstance(value, dict):
        if set(value) == {"__bytes__"} and isinstance(value["__bytes__"], str):
            return bytes.fromhex(value["__bytes__"])
        return {key: decode(item) for key, item in value.items()}
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return value


def encode_reply(value):
    if isinstance(value, (bytes, bytearray)):
        return {"__bytes__": bytes(value).hex()}
    if isinstance(value, (list, tuple)):
        return [encode_reply(item) for item in value]
    if isinstance(value, dict):
        return {key: encode_reply(item) for key, item in value.items()}
    return value


def pending_message(methods):
    if len(methods) == 1:
        return f"Await every oracle.{methods[0]} call before returning your result."
    return "Await every oracle call before returning your result."


class Runner:
    """One separate Python process for a batch, as the page keeps one Python worker."""

    def __init__(self, source, time_limit=TIME_LIMIT):
        self.source = source
        self.time_limit = time_limit
        self.process = subprocess.Popen(
            [sys.executable, str(HERE / "run_game.py"), "--child"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, cwd=str(HERE),
            text=True, encoding="utf-8", bufsize=1,
        )
        self.lines = queue.Queue()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()
        if self._next(START_LIMIT, "Python did not start").get("type") != "ready":
            raise GameStopped("The separate Python process did not start correctly.")

    def _read(self):
        for line in self.process.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def _next(self, seconds, late):
        try:
            line = self.lines.get(timeout=max(0.0, seconds))
        except queue.Empty:
            self.close()
            raise GameStopped(late) from None
        if line is None:
            self.close()
            raise GameStopped("Your program ended its Python process. Return your answer instead.")
        try:
            message = json.loads(line)
        except ValueError:
            self.close()
            raise GameStopped("The Python runner sent an invalid oracle request.") from None
        if not isinstance(message, dict):
            self.close()
            raise GameStopped("The Python runner sent an invalid oracle request.")
        return message

    def _send(self, message):
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()

    def play(self, game):
        """Run the program once against `game` and return the game's outcome dict."""
        methods = list(game.methods)
        deadline = time.monotonic() + self.time_limit
        late = f"Your program took longer than {self.time_limit:g} seconds in one game. The Python process was stopped."
        self._send({"type": "run", "source": self.source, "methods": methods, "pending_message": pending_message(methods)})
        while True:
            message = self._next(deadline - time.monotonic(), late)
            if message.get("type") == "query" and message.get("method") in methods:
                try:
                    reply = game.call(message["method"], decode(message.get("argument")))
                except Exception as error:  # the game is over at the first broken rule
                    self.close()
                    raise GameStopped(str(error)) from None
                self._send({"type": "reply", "value": encode_reply(reply)})
            elif message.get("type") == "done":
                if not message.get("ok"):
                    self.close()
                    raise GameStopped(str(message.get("message", "Python code failed.")))
                try:
                    return game.finish(decode(message.get("result")))
                except Exception as error:
                    self.close()
                    raise GameStopped(str(error)) from None
            else:
                self.close()
                raise GameStopped("The Python runner sent an invalid oracle request.")

    def close(self):
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait()
        self.reader.join(timeout=5)
        for stream in (self.process.stdin, self.process.stdout):
            try:
                stream.close()
            except OSError:
                pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def wilson(wins, trials):
    """The 95% Wilson interval for the success rate, as on the page."""
    z = 1.959963984540054
    rate = wins / trials
    scale = 1 + z * z / trials
    center = (rate + z * z / (2 * trials)) / scale
    radius = z * math.sqrt(rate * (1 - rate) / trials + z * z / (4 * trials * trials)) / scale
    return max(0.0, center - radius), min(1.0, center + radius)


def run_batch(make_game, source, trials, report=None):
    """Play `trials` fresh games in one separate process and return their outcome dicts.

    The first broken rule raises GameStopped. `report(number, outcome)` sees each completed game.
    """
    outcomes = []
    with Runner(source) as runner:
        for number in range(1, trials + 1):
            outcome = runner.play(make_game())
            outcomes.append(outcome)
            if report:
                report(number, outcome)
    return outcomes


def main(argv=None):
    from labkit.mac_race import EXERCISES

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("exercise", nargs="?", help="RAW, CMAC, M1 ... M6, A1 ... A8")
    parser.add_argument("program", nargs="?", help="your attack file")
    parser.add_argument("--trials", type=int, default=200, help="independent games (default 200)")
    parser.add_argument("--sound", action="store_true", help="play against the sound control instead")
    parser.add_argument("--list", action="store_true", help="list the exercises")
    args = parser.parse_args(argv)
    if args.list or not args.exercise:
        for ref, (identifier, kind, _factory) in EXERCISES.items():
            print(f"{ref:4} {identifier:24} {kind}")
        return 0
    ref = args.exercise.upper()
    if ref not in EXERCISES:
        raise SystemExit(f"Unknown exercise {args.exercise!r}. Try --list.")
    if not args.program:
        raise SystemExit("Name your attack file, e.g. python run_game.py M2 starters/M2.py")
    if not 1 <= args.trials <= MAX_TRIALS:
        parser.error(f"--trials must be from 1 to {MAX_TRIALS}")
    identifier, _kind, factory = EXERCISES[ref]
    source = Path(args.program).read_text(encoding="utf-8")
    variant = "sound" if args.sound else "weak"
    completed = []

    def report(number, outcome):
        completed.append(outcome)
        if args.trials <= 20:
            print(f"game {number}: {'WIN ' if outcome['won'] else 'loss'}  {outcome['title']}")

    try:
        run_batch(lambda: factory(variant), source, args.trials, report)
    except GameStopped as stop:
        print(f"RUN DID NOT COMPLETE: game {len(completed) + 1} stopped: {stop}")
        print(f"The batch stops here, as on the page: {len(completed)} games were completed, and a broken rule is never counted as a loss.")
        return 1
    wins = sum(bool(outcome["won"]) for outcome in completed)
    low, high = wilson(wins, len(completed))
    print(f"{ref} {identifier} ({variant}): {wins} wins in {len(completed)} games")
    print(f"  success rate {wins / len(completed):.4f}, Wilson 95% interval {low:.4f} to {high:.4f}")
    print("A sample is not a proof. Compare this with your own calculation.")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--child"]:
        child_main()
    else:
        sys.exit(main())
