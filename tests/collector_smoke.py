"""Send real template/data datagrams to the running GoFlow2 collector."""
import ipaddress
import socket
import struct
import time
import sys

def packed(fmt,*args):
    return struct.pack('!'+fmt,*args)

def flowset(kind, body):
    body += b'\0' * (-len(body)%4)
    return packed('HH',kind,4+len(body))+body

def datagram(version, domain, sequence, set_data):
    now=int(time.time())
    if version==10:
        return packed('HHIII',10,16+len(set_data),now,sequence,domain)+set_data
    return packed('HHIIII',9,1,10000,now,sequence,domain)+set_data

def send(s, host, version, domain, fields, values):
    template=flowset(2 if version==10 else 0,packed('HH',256,len(fields))+b''.join(packed('HH',*f) for f in fields))
    s.sendto(datagram(version,domain,0,template),(host,2055))
    time.sleep(0.7)
    body=b''.join(int(v).to_bytes(length,'big') if isinstance(v,int) else ipaddress.ip_address(v).packed for (_,length),v in zip(fields,values))
    s.sendto(datagram(version,domain,1,flowset(256,body)),(host,2055))

if __name__=='__main__':
    host=sys.argv[1] if len(sys.argv)>1 else '127.0.0.1'
    common=[(8,4),(12,4),(7,2),(11,2),(4,1),(1,4),(2,4)]
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        for version,domain,addr,inside in [(10,100,'203.0.113.101','10.90.0.1'),(9,101,'203.0.113.102','10.90.0.2'),(9,102,'203.0.113.103','10.90.0.3')]:
            fields=[(226,4),(228,2),(233,1)] if domain!=102 else [(40002,4),(40004,2),(40005,1)]
            send(s,host,version,domain,common+fields,['198.51.100.100',addr,56000,8443,6,123,3,inside,443,3])
    print('Sent IPFIX, NetFlow v9 standard, and NetFlow v9 NSEL templates and records.')
