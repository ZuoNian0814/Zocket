import json
import ModuleTool.PixelUI as ui
from ModuleTool.DeviceInfo import HostInfo, size_switch
from ModuleTool.SocketModule import Server, Client, response
import threading
import tkinter as tk
import os
from datetime import datetime
from  ModuleTool.EnDecode import Base64
from  ModuleTool.SystemTool import FileAssociationManager
from ModuleTool.QRcodeFun import generate_qr
import sys
from EncryptionTool import *
from tkinter import filedialog

def get_root_path():
    # 判断是否是打包后的exe
    if getattr(sys, 'frozen', False):
        # 打包后：返回exe所在的文件夹路径
        return os.path.dirname(sys.executable)
    # 正常运行.py：返回脚本所在目录
    return os.path.dirname(os.path.abspath(__file__))

script_dir = get_root_path()
base64 = Base64()
program_manager = FileAssociationManager("Zcret")

def get_config(path_name="config.json"):
    if os.path.isfile(path_name):
        with open(path_name, mode="r", encoding="utf-8") as f:
            encryption_config = json.loads(f.read())
    else:
        encryption_config = {
            "ExtName": "zorn",
            "HashTrunc": 16,
            "NsymSize": 32,
            "Compress": 1,
            "BlockSize": 1024**2*10,
            "PublicKey": "public_0.bin.zorn"
        }
        with open(path_name, mode="w", encoding="utf-8") as f:
            f.write(json.dumps(encryption_config, indent=4, ensure_ascii=False))
    return encryption_config
def save_config(path_name="config.json"):
    global encryption_config
    with open(path_name, mode="w", encoding="utf-8") as f:
        f.write(json.dumps(encryption_config, indent=4, ensure_ascii=False))
def clean_folder(root_dir: str, remove_subdirs: bool = False):
    if not os.path.isdir(root_dir):
        return
    for dirpath, dirnames, filenames in os.walk(root_dir, topdown=False):
        for name in filenames:
            file_path = os.path.join(dirpath, name)
            os.remove(file_path)

        if remove_subdirs:
            for name in dirnames:
                sub_dir = os.path.join(dirpath, name)
                os.rmdir(sub_dir)
    os.rmdir(root_dir)
def get_registration_config(path_name="registration_config.json"):
    if os.path.isfile(path_name):
        with open(path_name, mode="r", encoding="utf-8") as f:
            registration_config = json.loads(f.read())
    else:
        registration_config = {
            ".zorn": {
                "exe": f"{script_dir}\\Zcret.exe",
                "icon": f"{script_dir}\\icons\\zorn.ico"
            },
            ".zorns": {
                "exe": f"{script_dir}\\Zcret.exe",
                "icon": f"{script_dir}\\icons\\zorns.ico"
            },
            ".zornf": {
                "exe": f"{script_dir}\\Zcret.exe",
                "icon": f"{script_dir}\\icons\\zornf.ico"
            }
        }
        with open(path_name, mode="w", encoding="utf-8") as f:
            f.write(json.dumps(registration_config, indent=4, ensure_ascii=False))
    return registration_config
def get_Instructions_config(path_name="zocket_instructions_config.json"):
    if os.path.isfile(path_name):
        with open(path_name, mode="r", encoding="utf-8") as f:
            Instructions_config = json.loads(f.read())
    else:
        Instructions_config = [
            ["Zocket Version_1.0\n", "Title"],
            ["历史版本可能不互通，使用前请与对方沟通版本.\n", "Emphasize"],
            ["需双击安装根目录字体文件Pixel_Font.ttf，否则可能存在界面异常.\n", "Emphasize"],

            ["PublicKey\n", "Title"],
            ["用于加密通话，程序会在构建连接时自动交换，可公开，但请确保此密钥确实属于目标人员以防中间人攻击.\n", "Paragraph"],
            ["左侧空白区域左键绑定本地公钥，后续连接交换流程和解密时的哈希校验依赖此项，若为空无法解密.\n", "Paragraph"],

            ["PrivateKey\n", "Title"],
            ["用于解密文件的私钥，不可公开，必须隐蔽保存并避免丢失和损坏，每次开启程序都要在下方重新选择.\n", "Paragraph"],

            ["ExtName", "Title"],
            ["(str)\n", "Emphasize"],
            ["用于哈希校验.\n", "Paragraph"],

            ["HashTrunc", "Title"],
            ["(int)\n", "Emphasize"],
            ["哈希分隔符截断，加密产生的数据是多段字节包，以此为分隔符，越长越不容易出现解密错误，此值越大文件越大，最大64.\n", "Paragraph"],

            ["NsymSize", "Title"],
            ["(int)\n", "Emphasize"],
            ["纠错码容量，可以纠正每NsymSize/2数量的字节损坏，此值越大文件越大.\n", "Paragraph"],

            ["Compress", "Title"],
            ["(0/1)\n", "Emphasize"],
            ["是否对原始数据进行压缩，若加密时开启解密时也必须开启.\n", "Paragraph"],

            ["配置中任意值不相同的文件均无法解密.\n", "Emphasize"],
            ["若因私钥泄露导致需要重新生成密钥对，请确保本地旧加密文件同步更新或对旧私钥备份，否则可能导致文件无法修复.\n",
             "Emphasize"],
        ]
        with open(path_name, mode="w", encoding="utf-8") as f:
            f.write(json.dumps(Instructions_config, indent=4, ensure_ascii=False))
    return Instructions_config

registration_config = get_registration_config()
encryption_config = get_config()
program_manager.add_associations(registration_config)
print(program_manager.query_associations(list(registration_config.keys())))
Instructions_config = get_Instructions_config()

def get_key():
    global encryption_config
    if os.path.isfile(encryption_config["PublicKey"]):
        with open(encryption_config["PublicKey"], mode="r", encoding="utf-8") as f:
            pk = f.read()
    else:
        pk = None
    return pk

def get_PrivateKey(PrivateKey_path):
    PrivateKey_b = None
    if os.path.isfile(PrivateKey_path):
        if os.path.isfile(PrivateKey_path):
            if PrivateKey_path.split(".")[-1].lower() == 'png':
                img = Image.open(PrivateKey_path)
                PrivateKey_b = decode_with_ecc(bytes(lsb_extract(img)), nsym=encryption_config["NsymSize"])
            else:
                with open(PrivateKey_path, mode="rb") as f:
                    PrivateKey_b = f.read()
        else:
            PrivateKey_b = PrivateKey_path.encode()
    return PrivateKey_b

class MyServer(Server):
    def __init__(self, parents, ip='127.0.0.1', port=10274):
        super().__init__(ip, port)
        self.parents = parents

    @response
    def get_introduction(self, client_id):
        # print(client_id)
        return self.parents.config["introduction"]

    @response
    def get_public_key(self, client_id, public_key):
        # print(client_id, public_key)
        self.parents.public_keys[client_id] = public_key
        return get_key()

    def msg_handle(self, client_id, data):
        # print("Server_send:", self.parents.public_keys[client_id].encode())
        ExtName = encryption_config["ExtName"]
        HashTrunc = encryption_config["HashTrunc"]
        Compress = encryption_config["Compress"]
        data = pack(data, self.parents.public_keys[client_id].encode(), compress=Compress, system_name=ExtName.encode(), hash_truncate=HashTrunc)
        return data

    def handle_message(self, client_id, msg):
        # print("Server_handle_message:", "MC4CAQAwBQYDK2VuBCIEIPhULLZyAbOAALCcm4IoGkxliSSlpzq8FFwYtvWn8HBC".encode(),
        #       get_key().encode())
        ExtName = encryption_config["ExtName"]
        HashTrunc = encryption_config["HashTrunc"]
        Compress = encryption_config["Compress"]
        # BlockSize = encryption_config["BlockSize"]
        PrivateKey_path = self.parents.win.PrivateKey_Entry.get()
        PrivateKey_b = get_PrivateKey(PrivateKey_path)
        # print(PrivateKey_b)
        if PrivateKey_b:
            unpack_msg = unpack(msg, PrivateKey_b, get_key().encode(),
                         decompress=Compress, system_name=ExtName.encode(), hash_truncate=HashTrunc)
        else:
            unpack_msg = None
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
        if unpack_msg:
            self.parents.add_log("Server", f"From {self.clients[client_id]["ip"]}: {size_switch(len(unpack_msg))}")
            msg_json = json.loads(unpack_msg.decode())
            msg_type = msg_json["type"]
            content = msg_json["content"]
            if msg_type == "message":
                # print(client_id, content)
                # print(self.parents.message_config[client_id])
                # print(self.parents.message_win[client_id].message_config)
                self.parents.message_config[client_id].append({"content": content["text"], "role": "him", "time": now_str})
                self.parents.message_win[client_id].update_message()
        else:
            self.parents.message_config[client_id].append({"content": "******", "role": "him", "time": now_str})
            self.parents.message_win[client_id].update_message()
            self.parents.add_log("Server", f"From {self.clients[client_id]["ip"]}: Undecryptable ciphertext: {size_switch(len(msg))}", "reminder")

class MyClient(Client):
    def __init__(self, parents, server_ip='127.0.0.1', server_port=10274):
        super().__init__(server_ip, server_port)
        self.parents = parents

    @response
    def get_introduction(self):
        return self.parents.config["introduction"]

    def msg_handle(self, data):
        # print("Client_send:", self.parents.server_public_key.encode())
        ExtName = encryption_config["ExtName"]
        HashTrunc = encryption_config["HashTrunc"]
        Compress = encryption_config["Compress"]
        data = pack(data, self.parents.server_public_key.encode(), compress=Compress, system_name=ExtName.encode(), hash_truncate=HashTrunc)
        return data

    # 覆写父类的消息处理方法（接收时自动触发）
    def handle_message(self, msg):
        ExtName = encryption_config["ExtName"]
        HashTrunc = encryption_config["HashTrunc"]
        Compress = encryption_config["Compress"]
        # print("Client_handle_message:", "MC4CAQAwBQYDK2VuBCIEIPhULLZyAbOAALCcm4IoGkxliSSlpzq8FFwYtvWn8HBC".encode(), get_key().encode())
        PrivateKey_path = self.parents.win.PrivateKey_Entry.get()
        PrivateKey_b = get_PrivateKey(PrivateKey_path)
        # print(PrivateKey_b)
        if PrivateKey_b:
            unpack_msg = unpack(msg, PrivateKey_b, get_key().encode(),
                                decompress=Compress, system_name=ExtName.encode(), hash_truncate=HashTrunc)
        else:
            unpack_msg = None
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
        if unpack_msg:
            self.parents.add_log("Client", f"From Server: {size_switch(len(unpack_msg))}")
            msg_json = json.loads(unpack_msg.decode())
            msg_type = msg_json["type"]
            content = msg_json["content"]
            if msg_type == "message":
                # print(content)
                # print(self.parents.message_config)
                # print(self.parents.message_win.message_config)
                self.parents.message_config.append({"content": content["text"], "role": "him", "time": now_str})
                self.parents.message_win.update_message()
        else:
            self.parents.message_config.append({"content": "******", "role": "him", "time": now_str})
            self.parents.message_win.update_message()
            self.parents.add_log("Client", f"From Server: Undecryptable ciphertext: {size_switch(len(msg))}", "reminder")

def get_server_config(file_name="server_config.json"):
    server_config = []
    if not os.path.isfile(file_name):
        with open(file_name, mode="w", encoding="utf-8") as f:
            f.write(json.dumps(server_config, ensure_ascii=False, indent=4))
    else:
        with open(file_name, mode="r", encoding="utf-8") as f:
            server_config = json.loads(f.read())
    return server_config

def save_server_config(file_name="server_config.json"):
    global server_config
    with open(file_name, mode="w", encoding="utf-8") as f:
        f.write(json.dumps(server_config, ensure_ascii=False, indent=4))

def get_client_config(file_name="client_config.json"):
    client_config = []
    if not os.path.isfile(file_name):
        with open(file_name, mode="w", encoding="utf-8") as f:
            f.write(json.dumps(client_config, ensure_ascii=False, indent=4))
    else:
        with open(file_name, mode="r", encoding="utf-8") as f:
            client_config = json.loads(f.read())
    return client_config

def save_client_config(file_name="client_config.json"):
    global client_config
    with open(file_name, mode="w", encoding="utf-8") as f:
        f.write(json.dumps(client_config, ensure_ascii=False, indent=4))

server_config = get_server_config()
client_config = get_client_config()

class MessageWin:
    def __init__(self, parents, title, client_id=None, message_config=[]):
        self.parents = parents
        self.client_id = client_id
        self.win = ui.Toplevel(
            title=title,
            page_config=['Message', 'Info'],
            w=358, h=480-16
        )
        self.message_config = message_config
        self._message_page()

    def _message_page(self):
        page = self.win.screen_frames["Message"]
        font = "Minecraft AE Pixel"
        my_bg = ui.col_dict['bg']
        his_bg = ui.hex_color_avg((ui.col_dict['bg'], ui.col_dict['main']), weight=0.75)
        self.Message_text = ui.Text(page, width=32, height=14, font_size=10, spacing3=2, wrap=tk.WORD, tag_config=[
            {"tagName": "MyMessage", "font": (font, 10), "foreground": ui.col_dict['text'], "background": my_bg, "justify": "right"},
            {"tagName": "MyTime", "font": (font, 6), "foreground": ui.col_dict['light'], "background": my_bg, "justify": "right"},
            {"tagName": "HisMessage", "font": (font, 10), "foreground": ui.col_dict['text'], "background": his_bg, "justify": "left"},
            {"tagName": "HisTime", "font": (font, 6), "foreground": ui.col_dict['light'], "background": his_bg, "justify": "left"},
        ])
        self.Message_text.place(x=5, y=5)
        self.send_text = ui.Text(page, width=32, height=6, font_size=10, spacing3=5, wrap=tk.WORD)
        self.send_text.place(x=5, y=260)
        self.send_b = ui.Button(page, text="send", stroke=True, width=5, font_size=8, command=self.send)
        self.send_b.place(x=272, y=360)

        self.update_message()

    def send(self):
        content = self.send_text.get(0.0, "end")
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
        self.message_config.append({"content": content, "role": "self", "time": now_str})
        self.update_message()
        if self.client_id:
            self.parents.server.send_to_json(self.client_id, {"type": "message", "content": {"text": content}}, handle=True)
        else:
            self.parents.client.send_json({"type": "message", "content": {"text": content}}, handle=True)
        self.send_text.delete(0.0, "end")

    def update_message(self):
        try:
            self.Message_text.delete(0.0, "end")

            my_config = ["MyName", "MyMessage", "MyTime"]
            his_config = ["HisName", "HisMessage", "HisTime"]
            for message in self.message_config:
                role = message["role"]
                time_str = message["time"]
                content = message["content"]
                if role == "self":
                    config = my_config
                else:
                    config = his_config
                self.Message_text.insert("end", f"{time_str}\n", config[2])
                self.Message_text.insert("end", f"{content}\n", config[1])
            self.Message_text.text.see("end")
        except:
            pass

class ServerPage:
    def __init__(self, win, page_name, page, ip, config):
        self.message_win = {}
        self.message_config = {}
        self.win = win
        self.ip = ip
        self.config = config
        self.public_keys = {}
        self.server = MyServer(self, ip=ip, port=config["port"])
        self.server.bind_connect_hook(self.update_client)
        self.server.bind_disconnect_hook(self.disconnect_log)

        self.page_name = page_name

        ui.Label(page, text="> Server", font_size=8).place(x=5, y=5)
        self.close_b = ui.Button(page, text="X", fg="red", font_size=8, stroke=True, command=self.close)
        self.close_b.place(x=430, y=5)

        ui.Label(page, text="Entry:", font_size=8).place(x=5, y=30)
        self.entry_label = ui.Label(page, text=f"{ip}:{config["port"]}", font_size=8, fg=ui.col_dict["light"])
        self.entry_label.place(x=55, y=30)

        # tk.Frame(page, width=500, height=5, bg=ui.col_dict["bg"]).place(x=0, y=50)
        self.run_bar = ui.LoadingBar(page, length=460, width=5)
        self.run_bar.place(x=0, y=50)
        self.run_b = ui.Button(page, text="run", stroke=True, switch=True, command=(self.run, self.run), font_size=8)
        self.run_b.place(x=382, y=5)

        ui.Label(page, text="Introduction:", font_size=8).place(x=5, y=60)
        self.introduction_t = ui.Text(page, font_size=9, width=20, height=2)
        self.introduction_t.place(x=5, y=82)
        self.introduction_t.insert(0.0, config["introduction"])
        self.client_table = ui.Table(page, font_size=8, config={'Client': 75, 'IP': 111}, height=6)
        self.client_table.bind("<Double-Button-1>", self.client_table_click)
        self.client_table.place(x=5, y=135)

        tk.Frame(page, width=5, height=300, bg=ui.col_dict["bg"]).place(x=199, y=55)
        ui.Label(page, text="Log:", font_size=8).place(x=209, y=60)
        self.log_t = ui.Text(page, font_size=5, width=47, height=16, spacing3=3, tag_config=[
            {"tagName": "text", "font": ("Minecraft AE Pixel", 6), "foreground": ui.col_dict['text']},
            {"tagName": "error", "font": ("Minecraft AE Pixel", 6, "bold"), "foreground": ui.col_dict['error']},
            {"tagName": "pass", "font": ("Minecraft AE Pixel", 6, "bold"), "foreground": ui.col_dict['pass']},
            {"tagName": "reminder", "font": ("Minecraft AE Pixel", 6, "bold"), "foreground": ui.col_dict['reminder']},
            {"tagName": "light", "font": ("Minecraft AE Pixel", 6), "foreground": ui.col_dict['light']}
        ])
        self.log_t.place(x=209, y=82)

    def client_table_click(self, e):
        selected_item = self.client_table.table.selection()
        if not selected_item:
            return
        item_id = selected_item[0]
        row_index = self.client_table.table.index(item_id)
        values = self.client_table.table.item(item_id, "values")
        if not any(values):
            return
        introduction = self.server.request(values[0], "get_introduction")
        print(values)
        message_config = self.message_config.get(values[0])
        if message_config is None:
            self.message_config[values[0]] = []
        self.message_win[values[0]] = MessageWin(self, title=f"Client_{values[1]}", client_id=values[0],
        message_config=self.message_config[values[0]])

    def add_log(self, title, content, mode="text"):
        self.log_t.insert("end", f"{title}> ", "text")
        self.log_t.insert("end", f"{content}\n", mode)
        self.log_t.text.see("end")

    def run(self):
        if get_key() is None:
            ui.MessageBox("ServerError", "Please prepare the public key before opening the connection.",  "error")
            self.run_b.light_frame.configure(bg=ui.col_dict["bg"])
            self.run_b.configure(fg=ui.col_dict["text"])
            self.run_b.mode = False
            self.server.running = False
            return
        if self.server.running:
            self.server.close()
            self.add_log("Server", f"Close the server.", "reminder")
            self.run_bar.done(pass_mode=False)
        else:
            self.server.start()
            self.add_log("Server", f"Start the server: {self.config["port"]}.", "pass")
            self.run_bar.start()

    def disconnect_log(self, client_id):
        data = []
        for k, v in self.server.clients.items():
            if k == client_id:
                continue
            data.append([k, v["ip"]])
        self.add_log("Server", f"Disconnection: {self.server.clients[client_id]["ip"]}", mode="light")
        self.client_table.update(data)

    def update_client(self, client_id):
        data = []
        for k ,v in self.server.clients.items():
            data.append([k, v["ip"]])
        self.add_log("Server", f"New connection: {self.server.clients[client_id]["ip"]}", mode="light")
        self.client_table.update(data)

    def close(self):
        self.server.close()
        self.win.win.del_page(self.page_name)

class ClientPage:
    def __init__(self, win, page_name, page, ip, config):
        self.message_win = None
        self.message_config = []
        self.win = win
        self.ip = ip
        self.config = config
        self.server_public_key = None
        self.client = MyClient(self, server_ip=config["ip"], server_port=config["port"])
        self.client.bind_close_hook(self.forced_closure)
        self.running = False
        self.page_name = page_name

        ui.Label(page, text="> Client", font_size=8).place(x=5, y=5)
        self.close_b = ui.Button(page, text="X", fg="red", font_size=8, stroke=True, command=self.close)
        self.close_b.place(x=430, y=5)

        ui.Label(page, text="Target:", font_size=8).place(x=5, y=30)
        self.entry_label = ui.Label(page, text=f"{ip}:{config["port"]}", font_size=8, fg=ui.col_dict["light"])
        self.entry_label.place(x=65, y=30)

        self.message_b = ui.Button(page, text="> Message <", stroke=True, command=self.message_win_f, font_size=8)
        self.run_bar = ui.LoadingBar(page, length=460, width=5)
        self.run_bar.place(x=0, y=50)
        self.run_b = ui.Button(page, text="run", stroke=True, switch=True, command=(self.run, self.run), font_size=8)
        self.run_b.place(x=382, y=5)

        ui.Label(page, text="Introduction:", font_size=8).place(x=5, y=60)
        self.introduction_t = ui.Text(page, font_size=9, width=20, height=2)
        self.introduction_t.place(x=5, y=82)
        self.introduction_t.insert(0.0, config["introduction"])

        tk.Frame(page, width=200, height=5, bg=ui.col_dict["bg"]).place(x=0, y=145)
        ui.Label(page, text="Server_Introduction:", font_size=8).place(x=5, y=155)
        self.server_introduction_t = ui.Text(page, font_size=9, width=20, height=4)
        self.server_introduction_t.place(x=5, y=175)

        tk.Frame(page, width=5, height=300, bg=ui.col_dict["bg"]).place(x=199, y=55)
        ui.Label(page, text="Log:", font_size=8).place(x=209, y=60)
        self.log_t = ui.Text(page, font_size=5, width=47, height=16, spacing3=3, tag_config=[
            {"tagName": "text", "font": ("Minecraft AE Pixel", 6), "foreground": ui.col_dict['text']},
            {"tagName": "error", "font": ("Minecraft AE Pixel", 6, "bold"), "foreground": ui.col_dict['error']},
            {"tagName": "pass", "font": ("Minecraft AE Pixel", 6, "bold"), "foreground": ui.col_dict['pass']},
            {"tagName": "reminder", "font": ("Minecraft AE Pixel", 6, "bold"), "foreground": ui.col_dict['reminder']},
            {"tagName": "light", "font": ("Minecraft AE Pixel", 6), "foreground": ui.col_dict['light']}
        ])
        self.log_t.place(x=209, y=82)

    def message_win_f(self):
        if self.client.running:
            self.message_win = MessageWin(self, title="ServerMessage", message_config=self.message_config)

    def forced_closure(self):
        self.add_log("Client", f"Close the client.", "reminder")
        self.run_bar.done(pass_mode=False)
        self.run_b.light_frame.configure(bg=ui.col_dict["bg"])
        self.run_b.configure(fg=ui.col_dict["text"])
        self.run_b.mode = False
        if self.running:
            self.running = False
            ui.MessageBox("Disconnect", "Server shutdown, forced to disconnect.", "error")
            self.message_b.place_forget()

    def add_log(self, title, content, mode="text"):
        self.log_t.insert("end", f"{title}> ", "text")
        self.log_t.insert("end", f"{content}\n", mode)
        self.log_t.text.see("end")

    def run(self):
        if get_key() is None:
            ui.MessageBox("ClientError", "Please prepare the public key before opening the connection.",  "error")
            self.run_b.light_frame.configure(bg=ui.col_dict["bg"])
            self.run_b.configure(fg=ui.col_dict["text"])
            self.run_b.mode = False
            self.client.running = False
            return
        if self.client.running:
            self.running = False
            self.client.close()
            self.message_b.place_forget()
        else:
            try:
                self.client.start()
                self.add_log("Client", f"Connect: {self.config["ip"]}:{self.config["port"]}.", "pass")
                self.run_bar.start()
                self.running = True
                introduction = self.client.request("get_introduction")
                self.server_public_key = self.client.request("get_public_key", headers={"public_key": get_key()})
                self.server_introduction_t.delete(0.0, "end")
                self.server_introduction_t.insert(0.0, introduction)
                self.message_b.place(x=274, y=5)
            except ConnectionRefusedError as e:
                self.add_log("Client", f"The server is not turned on: {self.config["ip"]}:{self.config["port"]}.", "error")
                ui.MessageBox("Error", f"{e}", "error")
                self.run_b.light_frame.configure(bg=ui.col_dict["bg"])
                self.run_b.configure(fg=ui.col_dict["text"])
                self.run_b.mode = False
                self.client.running = False
                self.message_b.place_forget()

    def close(self):
        self.client.close()
        self.win.win.del_page(self.page_name)

class Win:
    def __init__(self):
        self.host = HostInfo()

        self.win = ui.Win(
            title='Zocket',
            # 顶端菜单
            menu_config={
                "Enc": {"New Key": self._new_key},
            },
            page_config=['Home', 'Setup'],
            w=480, h=373
        )
        self.Host_name = None
        self.Internal_IP = self.host.get_inner_ip()["ip"]
        self.Public_IP = None
        self.add_mode = 0
        self.sel_id = None

        self._home_page()
        self._setup_page()

    def _new_key(self):
        try:
            i = 0
            os.makedirs("Temporary", exist_ok=True)
            ext = encryption_config["ExtName"]
            private_file_name = f"Temporary/private_{i}.bin.{ext}"
            public_file_name = f"Temporary/public_{i}.bin.{ext}"
            while os.path.isfile(private_file_name) and os.path.isfile(public_file_name):
                i += 1
                private_file_name = f"Temporary/private_{i}.bin.{ext}"
                public_file_name = f"Temporary/public_{i}.bin.{ext}"
            private_bytes, public_bytes = x25519_cipher.generate_random_key()
            with open(private_file_name, mode="wb") as f:
                f.write(private_bytes)
            with open(public_file_name, mode="wb") as f:
                f.write(public_bytes)
            ui.MessageBox("NewKey", f"The key has been successfully created: {os.path.join(script_dir, "Temporary")}", mode='pass')
        except Exception as e:
            ui.MessageBox("NewKey Error", f"{e}", mode='error')

    def update_config_table(self):
        server = [(i, item["port"], item["introduction"]) for i, item in enumerate(server_config)]
        client = [(i, f'{item["ip"]}:{item["port"]}', item["introduction"]) for i, item in enumerate(client_config)]
        self.server_table.update(server)
        self.client_table.update(client)

    def _update_host_info(self):
        Host_name = self.host.get_hostname()["host"]
        Internal_IP = self.host.get_inner_ip()["ip"]
        Public_IP = self.host.get_public_ip()["ip"]
        if self.Host_name != Host_name or self.Internal_IP != Internal_IP or self.Public_IP != Public_IP:
            self.Host_name = Host_name
            self.Internal_IP = Internal_IP
            self.Public_IP = Public_IP
            data = [
                ["Host", Host_name],
                ["Internal", Internal_IP],
                ["Public", Public_IP]
            ]
            try:
                self.host_info_table.update(data)
            except RuntimeError: pass

    def update_host_info(self):
        threading.Thread(target=self._update_host_info).start()
        self.win.root.after(5000, self.update_host_info)

    def _home_page(self):
        def switch_mode():
            self.Port_IP_e.delete(0, "end")
            self.Introduction_t.delete(0.0, 'end')
            if self.add_mode:
                self.add_mode = 0
                title_label.configure(text="> Server")
                Port_IP_label.configure(text="Port:")
                self.Port_IP_e.place(x=246, y=30)
                self.Port_IP_e.configure(width=23)
            else:
                self.add_mode = 1
                title_label.configure(text="> Client")
                Port_IP_label.configure(text="Entry:")
                self.Port_IP_e.place(x=255, y=30)
                self.Port_IP_e.configure(width=22)
        def add_server_client():
            Port_IP = self.Port_IP_e.get()
            Introduction = self.Introduction_t.get(0.0, "end").strip()
            try:
                if self.add_mode:   # client
                    ip, port_str = Port_IP.strip().split(":")
                    port = int(port_str)
                    client_config.append({"ip": ip, "port": port, "introduction": Introduction})
                    save_client_config()
                else:   # server
                    port = int(Port_IP)
                    server_config.append({"port": port, "introduction": Introduction})
                    save_server_config()
            except Exception as e:
                ui.MessageBox("ValueError", "Input error, please check format: Entry: 0.0.0.0:1234, Port: int (1024~65535)", "error")

            self.update_config_table()
        def server_table_click(e):
            selected_item = self.server_table.table.selection()
            if not selected_item:
                return
            item_id = selected_item[0]
            row_index = self.server_table.table.index(item_id)
            values = self.server_table.table.item(item_id, "values")
            self.Port_IP_e.delete(0, "end")
            self.Introduction_t.delete(0.0, 'end')
            if not any(values):
                self.del_b.place_forget()
                self.save_b.place_forget()
                self.sel_id = None
                return
            self.sel_id = row_index
            self.del_b.place(x=87, y=180)
            self.save_b.place(x=134, y=180)
            if self.add_mode:
                switch_mode()
            self.Port_IP_e.insert(0, values[1])
            self.Introduction_t.insert(0.0, values[2])
        def client_table_click(e):
            selected_item = self.client_table.table.selection()
            if not selected_item:
                return
            item_id = selected_item[0]
            row_index = self.client_table.table.index(item_id)
            values = self.client_table.table.item(item_id, "values")
            self.Port_IP_e.delete(0, "end")
            self.Introduction_t.delete(0.0, 'end')
            if not any(values):
                self.del_b.place_forget()
                self.save_b.place_forget()
                self.sel_id = None
                return
            self.sel_id = row_index
            self.del_b.place(x=87, y=180)
            self.save_b.place(x=134, y=180)
            if not self.add_mode:
                switch_mode()
            self.Port_IP_e.insert(0, values[1])
            self.Introduction_t.insert(0.0, values[2])
        def del_server_client():
            confirmation_box = ui.ConfirmationBox(title="Delete", message="Are you sure you want to delete it?", mode='reminder')
            result = confirmation_box.get_result()
            if result:
                if self.add_mode:
                    client_config.pop(self.sel_id)
                    save_client_config()
                else:
                    server_config.pop(self.sel_id)
                    save_server_config()
            self.del_b.place_forget()
            self.save_b.place_forget()
            self.sel_id = None
            self.update_config_table()
            self.Port_IP_e.delete(0, "end")
            self.Introduction_t.delete(0.0, 'end')
        def save_server_client():
            confirmation_box = ui.ConfirmationBox(title="Save", message="Are you sure you want to save it?", mode='reminder')
            result = confirmation_box.get_result()
            Port_IP = self.Port_IP_e.get()
            Introduction = self.Introduction_t.get(0.0, "end").strip()
            if result:
                if self.add_mode:
                    ip, port_str = Port_IP.strip().split(":")
                    port = int(port_str)
                    client_config[self.sel_id] = {"ip": ip, "port": port, "introduction": Introduction}
                    save_client_config()
                else:
                    port = int(Port_IP)
                    server_config[self.sel_id] = {"port": port, "introduction": Introduction}
                    save_server_config()
            self.update_config_table()
        def server_page(e):
            selected_item = self.server_table.table.selection()
            if not selected_item:
                return
            item_id = selected_item[0]
            row_index = self.server_table.table.index(item_id)
            values = self.server_table.table.item(item_id, "values")
            if not any(values):
                return
            config = server_config[row_index]

            if len(self.win.page_config) >= 4:
                ui.MessageBox("Reminder", "Too many open windows, please close some of them.", "reminder")

            page_name = f"Server_{row_index}"
            if page_name in self.win.page_config:
                self.win.to_page(page_name)
                return
            self.win.add_page(page_name)
            page = self.win.screen_frames[page_name]
            ServerPage(self, page_name, page, self.Internal_IP, config)
            self.win.to_page(page_name)
        def client_page(e):
            selected_item = self.client_table.table.selection()
            if not selected_item:
                return
            item_id = selected_item[0]
            row_index = self.client_table.table.index(item_id)
            values = self.client_table.table.item(item_id, "values")
            if not any(values):
                return
            config = client_config[row_index]

            if len(self.win.page_config) >= 4:
                ui.MessageBox("Reminder", "Too many open windows, please close some of them.", "reminder")

            page_name = f"Client_{row_index}"
            if page_name in self.win.page_config:
                self.win.to_page(page_name)
                return
            self.win.add_page(page_name)
            page = self.win.screen_frames[page_name]
            ClientPage(self, page_name, page, config["ip"], config)
            self.win.to_page(page_name)

        page = self.win.screen_frames["Home"]
        self.host_info_table = ui.Table(page, {'Title': 80, 'Value': 100}, height=3, font_size=8)
        self.host_info_table.place(x=5, y=5)

        self.server_table = ui.Table(page, {'ID': 25, 'Server_Port': 155}, height=3, font_size=8)
        self.server_table.bind("<ButtonRelease-1>", server_table_click)
        self.server_table.bind("<Double-Button-1>", server_page)
        self.server_table.place(x=5, y=100)

        self.client_table = ui.Table(page, {'ID': 25, 'Client_Entry': 155}, height=3, font_size=8)
        self.client_table.bind("<ButtonRelease-1>", client_table_click)
        self.client_table.bind("<Double-Button-1>", client_page)
        self.client_table.place(x=5, y=195)

        tk.Frame(page, width=5, height=540, bg=ui.col_dict["bg"]).place(x=193, y=0)

        title_label = ui.Label(page, text="> Server", font_size=8)
        title_label.place(x=203, y=5)
        Port_IP_label = ui.Label(page, text="Port:", font_size=8)
        Port_IP_label.place(x=203, y=28)
        self.Port_IP_e = ui.Entry(page, width=23, font_size=9, stroke=False, fg=ui.col_dict["light"])
        self.Port_IP_e.place(x=246, y=30)
        ui.Label(page, text="Introduction:", font_size=8).place(x=203, y=51)
        self.Introduction_t = ui.Text(page, font_size=9, width=27, height=8)
        self.Introduction_t.place(x=203, y=72)
        self.del_b = ui.Button(self.Introduction_t.text, text="Del", width=4, font_size=8, command=del_server_client, fg="red")
        self.save_b = ui.Button(self.Introduction_t.text, text="Save", width=5, font_size=8, command=save_server_client)
        self.add_b = ui.Button(self.Introduction_t.text, text="Add", width=5, font_size=8, command=add_server_client)
        self.add_b.place(x=190, y=180)

        self.switch_b = ui.Button(page, text="< Mode Server", font_size=8, command=switch_mode)
        self.switch_b.place(x=345, y=5)

        self.update_host_info()
        self.update_config_table()

    def _setup_page(self):
        def new_public_key(e):
            file_path = filedialog.askopenfilename(
                title="请选择文件",
                initialdir=script_dir,
            )
            if file_path:
                encryption_config["PublicKey"] = file_path
                with open(file_path, mode='rb') as f:
                    PublicKey = f.read()
                print(PublicKey)
                PublicKey_qr_img = generate_qr(PublicKey, fill_color=ui.col_dict['text'],  back_color=ui.col_dict['bg'])
                self.PublicKey_img_label.update(PublicKey_qr_img)
        def get_private_key(e):
            file_path = filedialog.askopenfilename(
                title="请选择私钥文件",
                initialdir=script_dir,
            )
            if file_path:
                self.PrivateKey_Entry.delete(0, "end")
                self.PrivateKey_Entry.insert(0, file_path)
        page = self.win.screen_frames["Setup"]

        ui.Label(page, text="> Config", font_size=10).place(x=5, y=5)
        ui.Label(page, text="  ExtName:", font_size=8).place(x=5, y=30)
        ui.Label(page, text="  HashTrunc:", font_size=8).place(x=5, y=50)
        ui.Label(page, text="  NsymSize:", font_size=8).place(x=5, y=70)
        ui.Label(page, text="  Compress:", font_size=8).place(x=5, y=90)
        self.ExtName_e = ui.Entry(page, font_size=10, stroke=False, width=10, fg=ui.col_dict["light"])
        self.ExtName_e.place(x=85, y=30)
        self.ExtName_e.insert(0, encryption_config["ExtName"])
        self.HashTrunc_e = ui.Entry(page, font_size=10, stroke=False, width=8, fg=ui.col_dict["light"])
        self.HashTrunc_e.place(x=105, y=50)
        self.HashTrunc_e.insert(0, encryption_config["HashTrunc"])
        self.NsymSize_e = ui.Entry(page, font_size=10, stroke=False, width=9, fg=ui.col_dict["light"])
        self.NsymSize_e.place(x=95, y=70)
        self.NsymSize_e.insert(0, encryption_config["NsymSize"])
        self.Compress_e = ui.Entry(page, font_size=10, stroke=False, width=9, fg=ui.col_dict["light"])
        self.Compress_e.place(x=95, y=90)
        self.Compress_e.insert(0, encryption_config["Compress"])

        self.Save_b = ui.Button(page, text="Save", stroke=True, font_size=6, width=22, command=save_config)
        self.Save_b.place(x=15, y=110)

        tk.Frame(page, width=5, height=360, bg=ui.col_dict["bg"]).place(x=192, y=0)

        ui.Label(page, text="> Instructions", font_size=10).place(x=202, y=5)
        self.Instructions_t = ui.Text(page, width=24, height=9, wrap=tk.WORD, spacing3=9,
              tag_config=[
                  {"tagName": "Title", "font": ("Fusion Pixel 12px Mono zh_hans", 12, "bold"), "foreground": ui.col_dict['text']},
                  {"tagName": "Paragraph", "font": ("Fusion Pixel 12px Mono zh_hans", 8), "foreground": ui.col_dict['text']},
                  {"tagName": "Emphasize", "font": ("Fusion Pixel 12px Mono zh_hans", 8), "foreground": ui.col_dict['light']}
              ]
          )
        self.Instructions_t.place(x=202, y=30)
        for content in Instructions_config:
            self.Instructions_t.insert("end", *content)

        PublicKey_path = encryption_config["PublicKey"]
        if PublicKey_path and os.path.isfile(PublicKey_path):
            with open(PublicKey_path, mode='rb') as f:
                PublicKey = f.read()
            PublicKey_qr_img = generate_qr(PublicKey, fill_color=ui.col_dict['text'], back_color=ui.col_dict['bg'])
        else:
            PublicKey_qr_img = None
        self.PublicKey_img_label = ui.ImgLabel(page, img=PublicKey_qr_img, size=(182, 143))
        self.PublicKey_img_label.place(x=5, y=140)
        self.PublicKey_img_label.bind("<Button-1>", new_public_key)  # 左键点击

        ui.Label(page, text="PrivateKey:", font_size=10).place(x=202, y=260)
        self.PrivateKey_Entry = ui.Entry(page, font_size=10, stroke=False, width=13, fg=ui.col_dict["light"], show="*")
        self.PrivateKey_Entry.bind("<Button-3>", get_private_key)  # 左键点击
        self.PrivateKey_Entry.place(x=315, y=262)

    def mainloop(self):
        self.win.mainloop()

if __name__ == '__main__':
    win = Win()

    # MessageWin("Test_win")

    win.mainloop()

    clean_folder("Temporary")
