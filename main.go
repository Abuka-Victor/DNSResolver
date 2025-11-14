package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
)

// Header, question, answer, authority and space

type DNSHeader struct {
	Id      uint16
	QR      bool   // Query/Response Flag
	Opcode  uint8  // Operation Code
	AA      bool   // Authoritative Answer
	TC      bool   // Truncation
	RD      bool   // Recursion Desired
	RA      bool   // Recursion Available
	Z       uint8  // Reserved
	RCODE   uint8  // Response Code
	QDCount uint16 // Question Count
	ANCount uint16 // Answer Record Count
	NSCount uint16 // Authority Record Count
	ARCount uint16 // Additional Record Count
}

func (h *DNSHeader) Encode() []byte {
	var flags uint16
	if h.QR {
		flags |= 1 << 15
	}
	flags |= uint16(h.Opcode&0x0F) << 11
	if h.AA {
		flags |= 1 << 10
	}
	if h.TC {
		flags |= 1 << 9
	}
	if h.RD {
		flags |= 1 << 8
	}
	if h.RA {
		flags |= 1 << 7
	}
	flags |= uint16(h.Z&0x07) << 4
	flags |= uint16(h.RCODE & 0x0F)

	buf := make([]byte, 12)
	binary.BigEndian.PutUint16(buf[0:2], h.Id)
	binary.BigEndian.PutUint16(buf[2:4], flags)
	binary.BigEndian.PutUint16(buf[4:6], h.QDCount)
	binary.BigEndian.PutUint16(buf[6:8], h.ANCount)
	binary.BigEndian.PutUint16(buf[8:10], h.NSCount)
	binary.BigEndian.PutUint16(buf[10:12], h.ARCount)
	return buf
}

type Question struct {
	QName  string
	QType  uint16
	QClass uint16
}

func (q *Question) Encode(buf *[]byte, offsetMap map[string]int) {
	encodeName(q.QName, buf, offsetMap)

	qtype := make([]byte, 2)
	qclass := make([]byte, 2)
	binary.BigEndian.PutUint16(qtype, q.QType)
	binary.BigEndian.PutUint16(qclass, q.QClass)

	*buf = append(*buf, qtype...)
	*buf = append(*buf, qclass...)
}

type ResourceRecord struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	RData []byte
}

func (rr *ResourceRecord) Encode(buf *[]byte, offsetMap map[string]int) {
	encodeName(rr.Name, buf, offsetMap)

	t := make([]byte, 2)
	binary.BigEndian.PutUint16(t, rr.Type)
	*buf = append(*buf, t...)

	c := make([]byte, 2)
	binary.BigEndian.PutUint16(c, rr.Class)
	*buf = append(*buf, c...)

	ttl := make([]byte, 4)
	binary.BigEndian.PutUint32(ttl, rr.TTL)
	*buf = append(*buf, ttl...)

	rdlength := make([]byte, 2)
	binary.BigEndian.PutUint16(rdlength, uint16(len(rr.RData)))
	*buf = append(*buf, rdlength...)

	*buf = append(*buf, rr.RData...)
}

type Query struct {
	Header    DNSHeader
	Questions []*Question
	Answers   []*ResourceRecord
}

func (q *Query) Encode() []byte {
	buf := []byte{}
	headerBytes := q.Header.Encode()
	buf = append(buf, headerBytes...)

	offsetMap := map[string]int{}

	for _, question := range q.Questions {
		question.Encode(&buf, offsetMap)
	}

	for _, answer := range q.Answers {
		answer.Encode(&buf, offsetMap)
	}

	return buf
}

type Message struct {
	Header      *DNSHeader
	Questions   []*Question
	Answers     []*ResourceRecord
	Authorities []*ResourceRecord
	Additionals []*ResourceRecord
}

type parser struct {
	data []byte
	off  int
}

func (p *parser) readByte() byte {
	b := p.data[p.off]
	p.off++
	return b
}

func (p *parser) readUint16() uint16 {
	v := binary.BigEndian.Uint16(p.data[p.off:])
	p.off += 2
	return v
}

func (p *parser) readUint32() uint32 {
	t := binary.BigEndian.Uint32(p.data[p.off:])
	p.off += 4
	return t
}

func (p *parser) readQuestion() (*Question, error) {
	name, err := p.readName()
	if err != nil {
		return nil, err
	}

	return &Question{
		QName:  name,
		QType:  p.readUint16(),
		QClass: p.readUint16(),
	}, nil
}

func (p *parser) readResourceRecord() (*ResourceRecord, error) {
	name, err := p.readName()
	if err != nil {
		return nil, err
	}

	rr := &ResourceRecord{
		Name:  name,
		Type:  p.readUint16(),
		Class: p.readUint16(),
		TTL:   p.readUint32(),
	}

	rdlength := p.readUint16()
	if p.off+int(rdlength) > len(p.data) {
		return nil, errors.New("truncated rdata")
	}

	rr.RData = p.data[p.off : p.off+int(rdlength)]
	p.off += int(rdlength)

	return rr, nil
}

func (p *parser) readName() (string, error) {
	return p.readNameWithJumps(make(map[int]bool))
}

func (p *parser) readNameWithJumps(visited map[int]bool) (string, error) {
	var labels []string
	originalOffset := p.off // for comression jumps
	jumped := false         // whether we have followed a pointer

	for {
		if p.off >= len(p.data) {
			return "", errors.New("name out of range")
		}

		if visited[p.off] {
			return "", errors.New("compression loop detected")
		}

		length := int(p.data[p.off])
		p.off++

		// This is for if we find a compressed packet
		if length&0xC0 == 0xC0 {
			if p.off >= len(p.data) {
				return "", errors.New("truncated pointer")
			}
			ptr := ((length & 0x3F) << 8) | int(p.data[p.off])
			p.off++

			if ptr >= len(p.data) {
				return "", errors.New("pointer out of range")
			}

			visited[originalOffset] = true // mark offset as visited

			sub := &parser{data: p.data, off: ptr}
			name, err := sub.readNameWithJumps(visited)
			if err != nil {
				return "", err
			}
			if name != "" {
				labels = append(labels, name)
			}

			if !jumped {
				jumped = true // mark that we have followed a pointer
			}
			break // compression pointer is always the end
		}

		if length > 63 {
			return "", errors.New("label length too long")
		}

		if length == 0 {
			break // terminator case
		}

		if p.off+length > len(p.data) {
			return "", errors.New("truncated label")
		}

		label := string(p.data[p.off : p.off+length])
		p.off += length
		labels = append(labels, label)
	}

	return strings.Join(labels, "."), nil
}

func parseHeader(data []byte) (*DNSHeader, error) {
	if len(data) < 12 {
		return nil, errors.New("dns header too short")
	}

	h := &DNSHeader{}
	h.Id = binary.BigEndian.Uint16(data[0:2])
	flags := binary.BigEndian.Uint16(data[2:4])
	h.QR = (flags>>15)&1 == 1
	h.Opcode = uint8((flags >> 11) & 0xF)
	h.AA = (flags>>10)&1 == 1
	h.AA = (flags>>9)&1 == 1
	h.AA = (flags>>8)&1 == 1
	h.AA = (flags>>7)&1 == 1
	h.Z = uint8((flags >> 4) & 0x7)
	h.RCODE = uint8(flags & 0x7)

	h.QDCount = binary.BigEndian.Uint16(data[4:6])
	h.ANCount = binary.BigEndian.Uint16(data[6:8])
	h.NSCount = binary.BigEndian.Uint16(data[8:10])
	h.ARCount = binary.BigEndian.Uint16(data[10:12])

	return h, nil
}

func ParseMessage(buf []byte) (*Message, error) {
	h, err := parseHeader(buf)
	if err != nil {
		return nil, err
	}

	p := &parser{data: buf, off: 12}
	m := &Message{Header: h}

	for i := 0; i < int(h.QDCount); i++ {
		q, err := p.readQuestion()
		if err != nil {
			return nil, err
		}

		m.Questions = append(m.Questions, q)
	}

	for i := 0; i < int(h.ANCount); i++ {
		rr, err := p.readResourceRecord()
		if err != nil {
			return nil, err
		}

		m.Answers = append(m.Answers, rr)
	}

	for i := 0; i < int(h.NSCount); i++ {
		rr, err := p.readResourceRecord()
		if err != nil {
			return nil, err
		}

		m.Authorities = append(m.Authorities, rr)
	}

	for i := 0; i < int(h.ARCount); i++ {
		rr, err := p.readResourceRecord()
		if err != nil {
			return nil, err
		}

		m.Additionals = append(m.Additionals, rr)
	}

	return m, nil
}

func answerQuestion(q *Question) *ResourceRecord {
	return &ResourceRecord{
		Name:  q.QName,
		Type:  1,
		Class: 1,
		TTL:   60,
		RData: []byte{8, 8, 8, 8},
	}
}

func encodeName(name string, buf *[]byte, offsetMap map[string]int) {
	if name == "" {
		*buf = append(*buf, 0)
		return
	}

	labels := strings.Split(name, ".")
	for i := 0; i < len(labels); i++ {
		suffix := strings.Join(labels[i:], ".")
		if pos, ok := offsetMap[suffix]; ok {
			pointer := 0xC000 | pos
			p := make([]byte, 2)
			binary.BigEndian.PutUint16(p, uint16(pointer))
			*buf = append(*buf, p...)
			return
		}

		offsetMap[suffix] = len(*buf)

		label := labels[i]
		*buf = append(*buf, byte(len(label)))
		*buf = append(*buf, []byte(label)...)
	}

	*buf = append(*buf, 0x00) // terminating byte for QNAME
}

func main() {
	udpAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:2053")
	if err != nil {
		fmt.Println("Failed to resolve udp address:", err)
		return
	}

	resAddr, err := net.ResolveUDPAddr("udp", "8.8.8.8:53")
	if err != nil {
		fmt.Println("Failed to resolve resolver address:", err)
		return
	}

	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		fmt.Println("Failed to bind to addresss:", err)
		return
	}
	defer udpConn.Close()

	buf := make([]byte, 512)

	for {
		size, source, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			fmt.Println("Error receiving data:", err)
			break
		}

		receivedData := string(buf[:size])
		fmt.Printf("Received %d bytes from %s: %s\n", size, source, receivedData)

		message, err := ParseMessage(buf[:size])
		if err != nil {
			fmt.Println("Failed to parse DNS message:", err)
			// continue
		}
		var responseCode uint8 = 0
		if message.Header.Opcode != 0 {
			responseCode = 4
		}

		if responseCode == 0 {
			var allAnswers []*ResourceRecord

			for _, question := range message.Questions {
				singleQuery := Query{
					Header: DNSHeader{
						Id:      message.Header.Id,
						QR:      false,
						Opcode:  message.Header.Opcode,
						AA:      false,
						TC:      false,
						RD:      message.Header.RD,
						RA:      false,
						Z:       0,
						RCODE:   0,
						QDCount: 1,
						ANCount: 0, // one answer per question
						NSCount: 0,
						ARCount: 0,
					},
					Questions: []*Question{question},
					Answers:   []*ResourceRecord{},
				}

				queryData := singleQuery.Encode()

				resConn, err := net.DialUDP("udp", nil, resAddr)
				if err != nil {
					fmt.Println("Failed to connect to resolver:", err)
					continue
				}

				_, err = resConn.Write(queryData)
				if err != nil {
					fmt.Println("Unable to send query to resolver")
					resConn.Close()
					continue
				}

				responseData := make([]byte, 512)
				n, err := resConn.Read(responseData)
				resConn.Close()
				if err != nil {
					fmt.Println("Failed to read response from resolver:", err)
					continue
				}

				responseMessage, err := ParseMessage(responseData[:n])
				if err != nil {
					fmt.Println("Failed to parse response from resolver:", err)
					continue
				}

				allAnswers = append(allAnswers, responseMessage.Answers...)
			}

			finalResponse := Query{
				Header: DNSHeader{
					Id:      message.Header.Id,
					QR:      true,
					Opcode:  message.Header.Opcode,
					AA:      false,
					TC:      false,
					RD:      message.Header.RD,
					RA:      true,
					Z:       0,
					RCODE:   0,
					QDCount: uint16(len(message.Questions)),
					ANCount: uint16(len(allAnswers)),
					NSCount: 0,
					ARCount: 0,
				},
				Questions: message.Questions,
				Answers:   allAnswers,
			}

			responseBytes := finalResponse.Encode()

			_, err = udpConn.WriteToUDP(responseBytes, source)
			if err != nil {
				fmt.Println("Failed to send response:", err)
			}
			continue
		}

		header := DNSHeader{
			Id:      message.Header.Id,
			QR:      true,
			Opcode:  message.Header.Opcode,
			AA:      false,
			RD:      message.Header.RD,
			TC:      false,
			RA:      false,
			Z:       0,
			RCODE:   responseCode,
			QDCount: uint16(len(message.Questions)),
			ANCount: uint16(len(message.Questions)), // one answer per question
			NSCount: 0,
			ARCount: 0,
		}
		// question := Question{
		// 	QName:  message.Questions[0].QName,
		// 	QType:  1, // A record
		// 	QClass: 1, // IN class
		// }
		// answer := ResourceRecord{
		// 	Name:  message.Questions[0].QName,
		// 	Type:  1, // A record
		// 	Class: 1, // IN class
		// 	TTL:   60,
		// 	RData: []byte{8, 8, 8, 8},
		// }
		answers := []*ResourceRecord{}
		for _, question := range message.Questions {
			answer := answerQuestion(question)
			answers = append(answers, answer)
		}
		query := Query{
			Header:    header,
			Questions: message.Questions,
			Answers:   answers,
		}
		response := query.Encode()

		_, err = udpConn.WriteToUDP(response, source)
		if err != nil {
			fmt.Println("Failed to send response:", err)
		}
	}
}
