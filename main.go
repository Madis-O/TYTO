//main.go  TYTO seed
// Opens a raw socket on one interface and prints timestamp + length per packet. Linux only.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/gopacket/gopacket/pcapgo"
)

func main() {
	iface := flag.String("i", "vmbr2", "interface to sniff")
	flag.Parse()
	log.SetFlags(0)

	// raw sockets need root, no point going further without it
	if os.Geteuid() != 0 {
		log.Fatal("tyto: need root, run with sudo")
	}

	// pure go AF_PACKET socket, no cgo/libpcap bullshit, Linux only
	h, err := pcapgo.NewEthernetHandle(*iface)
	if err != nil {
		log.Fatalf("tyto: cant open %q: %v", *iface, err)
	}
	defer h.Close()

	for {
		_, ci, err := h.ReadPacketData()
		if err != nil {
			log.Fatalf("tyto: read on %q died: %v", *iface, err)
		}
		fmt.Println(ci.Timestamp.Format(time.RFC3339Nano), ci.Length)
	}
}
