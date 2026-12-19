// Command attack generates a demo dataset or simulates ransomware on it.
// For demos and tests only: it encrypts files with a random, discarded key.
package main

import (
	"flag"
	"fmt"
	"log"

	"vaultline/internal/dataset"
)

func main() {
	gen := flag.String("gen", "", "generate a demo dataset in DIR")
	enc := flag.String("encrypt", "", "simulate ransomware on DIR (irreversible)")
	flag.Parse()
	switch {
	case *gen != "":
		if err := dataset.Tree(*gen, 200, 40<<20, 5, 7); err != nil {
			log.Fatal(err)
		}
	case *enc != "":
		n, err := dataset.Attack(*enc, 0.7, true)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("encrypted %d files\n", n)
	default:
		flag.Usage()
	}
}
