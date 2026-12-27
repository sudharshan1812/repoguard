"""Runs the website on this computer: python dev.py, then open http://localhost:4104"""
import os
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

from api.scan import handler


class Site(SimpleHTTPRequestHandler):
    reply = handler.reply
    do_POST = handler.do_POST


ThreadingHTTPServer(("127.0.0.1", 4104), partial(Site, directory=os.path.join(os.path.dirname(os.path.abspath(__file__)), "public"))).serve_forever()
