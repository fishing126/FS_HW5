# HW5-1 Packet Capture & Analyze

> **課程作業**：利用 Raw Socket 與 `ioctl()` 進行封包擷取與分析  
> **截止日期**：2025/6/10 11:59:59 PM  
> **繳交**：上傳至 i-learning，檔名 `HW5-1_ID.zip`（原始碼 + 執行結果 PDF）

---

## 📂 檔案說明

| 檔案 | 說明 |
|------|------|
| `capture.c` | 主程式，實作 mode1 / mode2 / mode3 |
| `sender.c` | 5-1-4：IP Spoof 發送端（Raw Socket 偽造 IP） |
| `receiver.c` | 5-1-4：UDP 接收端 |
| `modifier.c` | 5-1-5：封包攔截 & Payload 修改 |
| `Makefile` | 一鍵編譯 |

---

## 🏠 回家操作指南（VirtualBox）

### Step 1 — VirtualBox 網路設定

> **重要**：請將 VM 的網路介面卡設定為 **Bridged Adapter**（橋接介面卡）
> - VirtualBox → 選擇你的 VM → 設定 → 網路 → 介面卡1 → 附加到：**橋接介面卡**
> - 這樣才能在混雜模式下看到其他機器的流量（mode3 需要）

### Step 2 — 啟動 VM，複製程式碼

```bash
# 方法A：clone 這個 repo
git clone https://github.com/fishing126/FS_HW5.git
cd FS_HW5

# 方法B：手動建立目錄
mkdir -p ~/HW5 && cd ~/HW5
# 再把各個 .c 檔和 Makefile 貼進去
```

### Step 3 — 安裝編譯工具 & 編譯

```bash
sudo apt update && sudo apt install -y gcc make

make
# 應該會生成：capture  sender  receiver  modifier
```

### Step 4 — 查詢網路介面名稱（Exercise 5-1-0）

```bash
ip a
```

**重點**：找到你的非 loopback 介面名稱，例如：
- `eth0`
- `enp0s3`（VirtualBox 常見）
- `ens33`

截圖存下來，這就是 5-1-0 的作答結果。

---

## 🚀 各題執行方式

### Exercise 5-1-1（30 分）— 統計 200 封包

```bash
sudo ./capture mode1 <介面名稱>
# 例如：
sudo ./capture mode1 enp0s3
```

**等待程式跑完（需要一點時間讓 200 封包進來）**  
可以同時在另一個終端機做一些網路操作（開瀏覽器、curl、ping）來產生流量。

```bash
# 另一個終端機（產生流量）
curl https://www.google.com
ping 8.8.8.8 -c 10
```

---

### Exercise 5-1-2（20 分）— 擷取 5 個 UDP 封包（目的 IP = 本機）

```bash
sudo ./capture mode2 <介面名稱>
```

**同時在另一個終端機產生 UDP 流量**（讓封包可以抓到）：
```bash
# 瀏覽器開 YouTube / 任何串流網站（大量 UDP）
# 或用 curl 觸發 HTTPS（有些用 QUIC/UDP）
# 或用 nc 發一些 UDP
echo "test" | nc -u 8.8.8.8 53
dig @8.8.8.8 google.com   # DNS 查詢（UDP port 53）
```

---

### Exercise 5-1-3（20 分）— 擷取 5 個 TCP 封包（src & dst 均非本機 IP）

> ⚠️ **需要 Bridged Adapter 才容易成功**！  
> 這個 mode 要抓到「不是送給你的」TCP 封包（別人機器之間的流量）

```bash
sudo ./capture mode3 <介面名稱>
```

如果等很久抓不到，代表網路上的其他設備流量不夠多，可以：
1. 讓同一個 Wi-Fi / LAN 上的其他設備多上網
2. 或者確認是否已切換到 Bridged Adapter 模式

---

### Exercise 5-1-4（15 分，進階）— IP Spoofing

**需要開兩個終端機**

```bash
# 先查詢你的 VM IP
ip a
# 假設 VM IP 是 192.168.1.50

# 終端機 1：啟動 Receiver
./receiver 0.0.0.0 9999

# 終端機 2：發送 Spoofed 封包
sudo ./sender 192.168.1.50 9999
```

**預期結果**：  
- Receiver 收到訊息後，顯示的 Source IP 會是 `1.2.3.4`（假的！），而非 Sender 的真實 IP  
- 這就是 IP Spoofing 的效果

截圖兩個視窗的輸出。

---

### Exercise 5-1-5（15 分，進階）— 封包 Payload 修改

**情境說明**：模擬 Man-in-the-Middle (MitM) 攻擊，攔截 UDP 封包，將 payload 內容轉為大寫並加上 `***TAMPERED***` 標記後重傳。

**需要開兩個終端機**

```bash
# 終端機 1：啟動封包修改器（監聽 port 8888）
sudo ./modifier <介面名稱> 8888

# 終端機 2：發送一個測試 UDP 封包
echo "hello secret message" | nc -u 127.0.0.1 8888
# 或指定本機 IP
echo "hello secret message" | nc -u 192.168.1.50 8888
```

**預期結果**：  
modifier 顯示攔截到封包，原始 payload 為 `hello secret message`，修改後為 `***TAMPERED***: HELLO SECRET MESSAGE`

截圖輸出。

---

## 📸 截圖 & PDF 製作建議

每個題目都需要截圖，然後合併成一份 PDF：

1. **Linux 截圖**：`gnome-screenshot` 或 `scrot`
2. **合併 PDF**：
   ```bash
   sudo apt install -y imagemagick
   convert *.png HW5-1_report.pdf
   ```
   或直接用 LibreOffice Writer 貼圖後匯出 PDF。

---

## 📦 打包繳交

```bash
cd ~
zip -r HW5-1_學號.zip HW5/
```

然後上傳到 i-learning。

---

## ❓ 常見問題

| 問題 | 解決方式 |
|------|---------|
| `socket: Operation not permitted` | 加 `sudo` 執行 |
| mode3 一直抓不到封包 | 確認 VirtualBox 使用 Bridged Adapter |
| receiver 收到的 Source IP 不是假的 | 確認用 `sudo ./sender`（需要 root 建立 raw socket） |
| `make` 失敗 | 執行 `sudo apt install gcc make` |
| modifier 攔截不到封包 | 確認介面名稱正確，且發送端 IP 與介面相符 |

---

## 📧 TA 聯絡

- **Email**：niweixuan0418@gmail.com
