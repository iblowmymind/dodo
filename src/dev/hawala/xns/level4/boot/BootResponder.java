/*
Copyright (c) 2019, Dr. Hans-Walter Latz
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:
    * Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above copyright
      notice, this list of conditions and the following disclaimer in the
      documentation and/or other materials provided with the distribution.
    * The name of the author may not be used to endorse or promote products
      derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDER "AS IS" AND ANY EXPRESS
OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS;
OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR
OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF
ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

package dev.hawala.xns.level4.boot;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import dev.hawala.xns.EndpointAddress;
import dev.hawala.xns.MachineIds;
import dev.hawala.xns.level1.IDP;
import dev.hawala.xns.level1.IDP.PacketType;
import dev.hawala.xns.level2.Error;
import dev.hawala.xns.level2.SPP;
import dev.hawala.xns.level2.SppConnection;
import dev.hawala.xns.network.iIDPReceiver;
import dev.hawala.xns.network.iIDPSender;

/**
 * Implementation of the responder for the Boot-Service, supporting both
 * the SimpleRequest/SimpleData and SPP variants of the boot protocol for
 * transmitting boot-files (microcode, germ, boot-file) to a requesting
 * machine.
 * 
 * @author Dr. Hans-Walter Latz / Berlin (2019)
 */
public class BootResponder implements iIDPReceiver {
		
	// seed for local connection IDs
	private int lastConnId = (int)(System.currentTimeMillis() & 0xFFFF);
	
	// our own address
	private EndpointAddress localEndpoint = null;
	
	// our packet sink
	private iIDPSender sender = null;
	
	// base directory for the boot files
	private final File baseDir;
	
	// map Boot-File-Number => filename of the boot file 
	private final Map<Long,File> bootFiles = new HashMap<>();
	
	// boot requests in progress
	private final Map<Integer,Request> requests = new HashMap<>();
	
	// verbose logging?
	private final boolean verbose;
	
	// SubSequenceTypes (SST types)
	private static final byte SST_DATA = 0;
	
	
	public BootResponder(String baseDirName, boolean verbose) {
		this.baseDir = (baseDirName != null) ? new File(baseDirName) : new File(".");
		if (!this.baseDir.exists() || !this.baseDir.isDirectory() || !this.baseDir.canRead()) {
			throw new IllegalArgumentException("Invalid base directory name: " + baseDirName);
		}
		this.verbose = verbose;
		
		// load the definition of the boot files (with their IDs) present in the base directory
		this.loadBootServiceProfile();
	}
	
	// interpret the BootService.profile file in the original Xerox format,
	// providing the boot files mentioned there and found in the base directory
	private void loadBootServiceProfile() {
		Path path = Paths.get(this.baseDir.getAbsolutePath(), "BootService.profile");
		try {
			List<String> lines = Files.readAllLines(path);
			for (String line : lines) {
				line = line.trim();
				if (!line.startsWith("Key:")) {
					continue;
				}
				String[] parts = line.split(" ");
				if (parts.length == 5) {
					try {
						long bootFileId = Long.parseLong(parts[3], 8);
						File bootFile = new File(this.baseDir, parts[4]);
						if (bootFile.exists() && bootFile.canRead() && !bootFile.isDirectory()) {
							this.bootFiles.put(bootFileId, bootFile);
							this.logf("bootSvc: bootFileId 0x%012X -> %s\n", bootFileId, parts[4]);
						}
					} catch (NumberFormatException nfe) {
						continue;
					}
				}
			}
		} catch (IOException e) {
			return;
		}
	}
	
	@Override
	public void start(EndpointAddress localEndpoint, iIDPSender sender) {
		this.localEndpoint = localEndpoint;
		this.sender = sender;
	}

	@Override
	public void accept(IDP rcvIdp) {
		if (this.sender == null) { return; } // service currently stopped...
		
		PacketType packetType = rcvIdp.getPacketType();
		if (packetType == PacketType.BOOT_SERVER_PACKET) {
			this.logf("boot-server-packet %s\ndata: 0x %04X %04X %04X %04X %04X %04X\n",
					rcvIdp.toString(),
					rcvIdp.rdCardinal(0), rcvIdp.rdCardinal(2), rcvIdp.rdCardinal(4),
					rcvIdp.rdCardinal(6), rcvIdp.rdCardinal(8), rcvIdp.rdCardinal(10));
			int reqType = rcvIdp.rdCardinal(0);
			if (reqType == 1) { // simpleRequest
				// get request data
				long bfn0 = rcvIdp.rdCardinal(2);
				long bfn1 = rcvIdp.rdCardinal(4);
				long bfn2 = rcvIdp.rdCardinal(6);
				long bfn = (bfn0 << 32) | (bfn1 << 16) | bfn2;
				this.logf(
						"## bootSvc: processing simple-request from 0x%012X for boot-file-number 0x%012X\n",
						rcvIdp.getSrcHost(), bfn);
				
				// start new download session
				if (!this.bootFiles.containsKey(bfn)) {
					this.logf("## bootSvc : ERROR -> no bootfile defined for boot-file-number 0x%012X\n", bfn);
					return;
				}
				File bootfile = this.bootFiles.get(bfn);
				this.logf(
						"## bootSvc: sending file '%s' via simpleFile for boot-file-number 0x%012X\n",
						bootfile.getName(), bfn);
				
				// prepare idp packet for sending the boot file
				IDP idp = new IDP().asReplyTo(rcvIdp).withSource(this.localEndpoint);
				idp.wrCardinal(0, 2); // simpleData (response to simpleRequest)
				idp.wrCardinal(2, (int)bfn0);
				idp.wrCardinal(4, (int)bfn1);
				idp.wrCardinal(6, (int)bfn2);
				
				// start sending thread
				try {
					BufferedInputStream bis = new BufferedInputStream(new FileInputStream(bootfile));
					Thread thr = new Thread(new SimpleDataSender(bis, idp, this.sender, this.verbose));
					thr.setDaemon(true);
					thr.start();
				} catch (FileNotFoundException e) {
					this.logf(
						"## bootSvc : ERROR -> failed to access bootfile boot-file-number 0x%012X: %s\n",
						bfn, e.getMessage());
					return;
				}
			} else if (reqType == 3) { // sppRequest
				// get request data
				long bfn0 = rcvIdp.rdCardinal(2);
				long bfn1 = rcvIdp.rdCardinal(4);
				long bfn2 = rcvIdp.rdCardinal(6);
				long bfn = (bfn0 << 32) | (bfn1 << 16) | bfn2;
				int otherConnectionID = rcvIdp.rdCardinal(8);
				this.logf(
					"## bootSvc: processing SPP-request from 0x%012X connID 0x%04X for boot-file-number 0x%012X\n",
					rcvIdp.getSrcHost(), otherConnectionID, bfn);
				
				// start new download session
				if (!this.bootFiles.containsKey(bfn)) {
					this.logf("## bootSvc : ERROR -> no bootfile defined for boot-file-number 0x%012X\n", bfn);
					return;
				}
				int myConnectionID = (this.lastConnId + 3) & 0xFFFF;
				this.lastConnId = myConnectionID;
				try {
					File bootfile = this.bootFiles.get(bfn);
					byte[] bootfileData = Files.readAllBytes(bootfile.toPath());
					int key = (otherConnectionID << 16) | myConnectionID;
					Request request = new Request(bootfileData);
					this.requests.put(key, request);
					this.logf("## bootSvc: created session key 0x%08X for request, providing boot file '%s'\n", key, bootfile.getName());
					
					// send SPP "connection opened" packet response
					SPP spp = new SPP();
					spp.idp.asReplyTo(rcvIdp).withSource(this.localEndpoint);
					spp.asSystemPacket()
						.setDstConnectionId(otherConnectionID)
						.setSrcConnectionId(myConnectionID)
						.setSequenceNumber(0)
						.setAllocationNumber(0)
						.setAcknowledgeNumber(0)
						.setDatastreamType(SST_DATA);
					this.dumpSpp("## bootSvc - 1st reply SPP (connection open reply):", spp);
					this.sender.send(spp.idp);
					
					Thread thr = new Thread(new SppDataSender(request, rcvIdp, otherConnectionID, myConnectionID, key));
					thr.setDaemon(true);
					thr.start();
				} catch (IOException e) {
					this.logf(
						"## bootSvc : ERROR -> failed to access bootfile boot-file-number 0x%012X: %s\n",
						bfn, e.getMessage());
					return;
				}
				
//				// send SPP "connection opened" packet response
//				// with request to acknowledge for triggering the send mechanism 
//				SPP spp = new SPP();
//				spp.idp.asReplyTo(rcvIdp).withSource(this.localEndpoint);
//				spp.asSystemPacket()
//					.asSendAcknowledge()
//					.setDstConnectionId(otherConnectionID)
//					.setSrcConnectionId(myConnectionID)
//					.setSequenceNumber(0)
//					.setAllocationNumber(0)
//					.setAcknowledgeNumber(0)
//					.setDatastreamType(SST_DATA);
//				this.dumpSpp("## bootSvc - reply SPP:", spp);
//				this.sender.send(spp.idp);
			} else {
				this.logf("## bootSvc: unsupported request type %d, ignoring request\n", reqType);
			}
		} else if (packetType == PacketType.SPP) {
			// packet in a SPP-flavor boot file transfer: check the session
			SPP rcvSpp = new SPP(rcvIdp);
			this.dumpSpp("## bootSvc - ingone SPP:", rcvSpp);
			int key = (rcvSpp.getSrcConnectionId() << 16) | rcvSpp.getDstConnectionId();
			Request request = this.requests.get(key);
			this.logf(
				"## bootSvc: resulting session key 0x%08X -> request found: %s\n",
				key, Boolean.toString(request != null));
			if (request == null) {
				return; // no session => no response possible
			}
			
			int sst = rcvSpp.getDatastreamType() & 0xFF;
			if (sst == SST_DATA) {
				// data packets in this boot protocol direction are flow-control updates;
				// the sender thread uses them to advance or retransmit the send window
				boolean windowUpdated = request.updateWindow(
						rcvSpp.getAcknowledgeNumber(),
						rcvSpp.getAllocationNumber());
				if (windowUpdated) {
					this.logf(
						"## bootSvc: send window update for session 0x%08X: ackNo=%d allocNo=%d\n",
						key, rcvSpp.getAcknowledgeNumber(), rcvSpp.getAllocationNumber());
				}
			} else if (sst == SppConnection.SST_CLOSE_REQUEST || sst == SppConnection.SST_CLOSE_CONFIRM) {
				// this is either:
				// -> a request from the booting machine to close: reply with close confirmation
				// or
				// -> the response to our close request: we have to reply with (also) a confirmation
				SPP rplySpp = new SPP();
				rplySpp.idp.asReplyTo(rcvIdp).withSource(this.localEndpoint);
				rplySpp
					.setDstConnectionId(rcvSpp.getSrcConnectionId())
					.setSrcConnectionId(rcvSpp.getDstConnectionId())
					.setSequenceNumber(rcvSpp.getAcknowledgeNumber())
					.setAllocationNumber(0)
					.setAcknowledgeNumber(0)
					.setDatastreamType((byte)SppConnection.SST_CLOSE_CONFIRM);
				this.sendIDP(rplySpp);
				
				// if drop request => this will silently ignore the SST_CLOSE_CONFIRM reply to our confirmation packet
				request.close();
				this.requests.remove(key);
				this.logf("## bootSvc: closed session 0x%08X\n", key);
			}
		}
		
	}
	
	private void sendIDP(SPP spp) {
		int sendInterval = MachineIds.getCfgInt(spp.idp.getDstHost(), MachineIds.CFG_BOOTSVC_SPPDATA_SEND_INTERVAL, 20);
		try { Thread.sleep(sendInterval); } catch (InterruptedException ie) { /* ignored */ };
		this.dumpSpp("## bootSvc - reply SPP:", spp);
		this.sender.send(spp.idp);
	}

	@Override
	public void acceptError(Error err) {
		// error notifications currently ignored
	}

	@Override
	public void stopped() {
		this.sender = null;
	}
	
	/*
	 * logging
	 */
	
	private void dumpSpp(String prefix, SPP spp) {
		this.logf(
				"%s srcAdr=%012X dstAdr=%012X srcId=%04X dstId=%04X%s%s sst=%d seqNo=%d ackNo=%d allocNo=%d dataLen=%d\n",
				prefix,
				spp.idp.getSrcHost(),
				spp.idp.getDstHost(),
				spp.getSrcConnectionId(),
				spp.getDstConnectionId(),
				(spp.isSystemPacket()) ? " system" : "",
				(spp.isSendAcknowledge()) ? " sendAck" : "",
				spp.getDatastreamType(),
				spp.getSequenceNumber(),
				spp.getAcknowledgeNumber(),
				spp.getAllocationNumber(),
				spp.getPayloadLength()
				);
	}
	
	private void logf(String pattern, Object... args) {
		if (this.verbose) { System.out.printf(pattern, args); }
	}
	
	private void logln(String s) {
		if (this.verbose) { System.out.println(s); }
	}
	
	/*
	 * helper classes
	 */
	
	// implementation of the thread sending a boot file
	// as sequence of simpleData packets
	private static class SimpleDataSender implements Runnable {
		
		private final IDP idp;
		private InputStream src;
		private final iIDPSender sender;
		private final boolean verbose;
		private final int simpleDataSendInterval;
		
		private int nextPageNo = 1;
		
		private SimpleDataSender(InputStream src, IDP idp, iIDPSender sender, boolean verbose) {
			this.idp = idp;
			this.sender = sender;
			this.src = src;
			this.verbose = verbose;
			
			this.simpleDataSendInterval = MachineIds.getCfgInt(idp.getDstHost(), MachineIds.CFG_BOOTSVC_SIMPLEDATA_SEND_INTERVAL, 40);
		}

		@Override
		public void run() {
			boolean done = false;
			long startMs = System.currentTimeMillis();
			try {
				while(!done) {
					Thread.sleep(this.simpleDataSendInterval);
					int pageNo = this.nextPageNo++;
					this.idp.wrCardinal(8, pageNo);
					int packetLength = 10;
					int bootfileBytes = this.fillPage(this.idp);
					done = (bootfileBytes < 1);
					packetLength += bootfileBytes;
					this.idp.setPayloadLength(packetLength);
					this.sender.send(this.idp);
					if (this.verbose) {
						System.out.printf("## bootSvc - simpleData: at +%d sent %d bootfile bytes%s\n",
								System.currentTimeMillis() - startMs,
								bootfileBytes,
								done ? " - transfer done" : "");
					}
				}
			} catch (InterruptedException e) {
				this.close();
			}
			
		}
		
		private int fillPage(IDP idp) {
			if (this.src == null) {
				return 0;
			}
			int byteCount = 0;
			try {
				for (int i = 0; i < 512; i++) {
					int b = this.src.read();
					if (b < 0) {
						this.close();
						break;
					}
					idp.wrByte(10 + i, (byte)b);
					byteCount++;
				}
			} catch (IOException e) {
				this.close();
			}
			return byteCount;
		}
		
		private void close() {
			if (this.src == null) { return; }
			try {
				this.src.close();
			} catch (IOException e) {
				// ignored
			}
			this.src = null;
		}
	}
	
	// representation of a running SPP transfer request
	private static class Request {
		private final byte[] bootfileData;
		private final int dataPageCount;

		private int nextSeqNo = 0;
		private int peerAckNo = 0;
		private int peerAllocNo = 0;
		private int resendCycles = 0;
		private int resendTimeoutMillis = 500;
		private long nextResendMillis;
		private boolean closed = false;

		private Request(byte[] bootfileData) {
			this.bootfileData = bootfileData;
			this.dataPageCount = (bootfileData.length + 511) / 512;
			this.nextResendMillis = System.currentTimeMillis() + this.resendTimeoutMillis;
		}

		public synchronized boolean updateWindow(int ackNo, int allocNo) {
			boolean updated = false;
			if (ackNo > this.peerAckNo) {
				this.peerAckNo = ackNo;
				updated = true;
			}
			if (allocNo > this.peerAllocNo) {
				this.peerAllocNo = allocNo;
				updated = true;
			}
			if (updated) {
				this.resendCycles = 0;
				this.nextResendMillis = System.currentTimeMillis() + this.resendTimeoutMillis;
				this.notifyAll();
			}
			return updated;
		}

		public synchronized void setResendTimeout(int resendTimeoutMillis) {
			this.resendTimeoutMillis = resendTimeoutMillis;
			this.nextResendMillis = System.currentTimeMillis() + resendTimeoutMillis;
		}

		public synchronized void close() {
			this.closed = true;
			this.notifyAll();
		}
	}

	// windowed sender for one SPP boot-file transfer. The receiver advertises
	// the first not-yet-received sequence number as ackNo and the last sequence
	// number it can accept as allocNo; send up to that window instead of waiting
	// for each individual packet acknowledgment.
	private class SppDataSender implements Runnable {
		private static final int WINDOW_LENGTH = 8;
		private static final int PAGE_SIZE = 512;

		private final Request request;
		private final IDP requestIdp;
		private final int dstConnectionId;
		private final int srcConnectionId;
		private final int sessionKey;
		private final int sendInterval;
		private final int resendDelay;
		private final int resendTimeout;
		private final int resendPacketCount;
		private final int maxResendCycles;

		private long nextSendTimestamp = System.currentTimeMillis();

		private SppDataSender(Request request, IDP requestIdp, int dstConnectionId, int srcConnectionId, int sessionKey) {
			this.request = request;
			this.requestIdp = requestIdp;
			this.dstConnectionId = dstConnectionId;
			this.srcConnectionId = srcConnectionId;
			this.sessionKey = sessionKey;
			long machineId = requestIdp.getSrcHost();
			this.sendInterval = MachineIds.getCfgInt(machineId, MachineIds.CFG_BOOTSVC_SPPDATA_SEND_INTERVAL, 20);
			this.resendDelay = MachineIds.getCfgInt(machineId, MachineIds.CFG_SPP_RESEND_DELAY, 20);
			this.resendTimeout = MachineIds.getCfgInt(machineId, MachineIds.CFG_SPP_HANDSHAKE_RESEND_COUNTDOWN, 50) * 10;
			this.resendPacketCount = MachineIds.getCfgInt(machineId, MachineIds.CFG_SPP_RESEND_PACKET_COUNT, 2);
			this.maxResendCycles = MachineIds.getCfgInt(machineId, MachineIds.CFG_SPP_HANDSHAKE_MAX_RESENDS, 5);
			this.nextSendTimestamp = System.currentTimeMillis() + this.sendInterval;
			request.setResendTimeout(this.resendTimeout + this.resendDelay);
		}

		@Override
		public void run() {
			try {
				while (true) {
					boolean terminate = false;
					synchronized (this.request) {
						if (this.request.closed) {
							return;
						}

						while (!this.request.closed
								&& this.request.nextSeqNo <= this.request.peerAllocNo
								&& this.request.nextSeqNo <= this.request.dataPageCount
								&& this.request.nextSeqNo - this.request.peerAckNo < WINDOW_LENGTH) {
							this.sendPacket(this.request.nextSeqNo, false);
							this.request.nextSeqNo++;
						}

						if (this.request.peerAckNo > this.request.dataPageCount) {
							return; // the close packet was acknowledged
						}

						long now = System.currentTimeMillis();
						int unackedCount = this.request.nextSeqNo - this.request.peerAckNo;
						if (unackedCount > 0 && now >= this.request.nextResendMillis) {
							if (this.request.resendCycles >= this.maxResendCycles) {
								BootResponder.this.logf(
									"## bootSvc: closing session 0x%08X after %d resend cycles without acknowledgment\n",
									this.sessionKey, this.request.resendCycles);
								this.request.close();
								BootResponder.this.requests.remove(this.sessionKey);
								return;
							}

							int resent = 0;
							for (int seqNo = this.request.peerAckNo;
									seqNo < this.request.nextSeqNo && resent < this.resendPacketCount;
									seqNo++) {
								this.sendPacket(seqNo, true);
								resent++;
							}
							this.request.resendCycles++;
							this.request.nextResendMillis = System.currentTimeMillis() + this.resendTimeout + this.resendDelay;
						}

						terminate = this.request.closed;
					}
					if (terminate) {
						return;
					}
					Thread.sleep(Math.min(this.sendInterval, 10));
				}
			} catch (InterruptedException e) {
				this.request.close();
			}
		}

		private void sendPacket(int seqNo, boolean resend) throws InterruptedException {
			SPP spp = new SPP();
			spp.idp.asReplyTo(this.requestIdp);

			boolean closePacket = seqNo == this.request.dataPageCount;
			if (!closePacket) {
				int offset = seqNo * PAGE_SIZE;
				int length = Math.min(PAGE_SIZE, this.request.bootfileData.length - offset);
				spp.wrBytes(0, length, this.request.bootfileData, offset, length);
				spp.setPayloadLength(length);
			} else {
				spp.setPayloadLength(0);
			}

			spp.setDstConnectionId(this.dstConnectionId)
				.setSrcConnectionId(this.srcConnectionId)
				.setAllocationNumber(0)
				.setAcknowledgeNumber(0)
				.setDatastreamType(closePacket ? (byte)SppConnection.SST_CLOSE_REQUEST : SST_DATA)
				.setSequenceNumber(seqNo);
			if (!closePacket) {
				spp.asSendAcknowledge();
			}

			this.transmitPacket(spp, resend);
		}

		private void transmitPacket(SPP spp, boolean resend) throws InterruptedException {
			long now = System.currentTimeMillis();
			if (now < this.nextSendTimestamp) {
				Thread.sleep(this.nextSendTimestamp - now);
				now = System.currentTimeMillis();
			}
			BootResponder.this.dumpSpp(
				resend ? "## bootSvc - resend SPP:" : "## bootSvc - reply SPP:", spp);
			BootResponder.this.sender.send(spp.idp);
			this.nextSendTimestamp = now + this.sendInterval;
		}
	}

}
