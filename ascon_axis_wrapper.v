// ============================================================================
// ascon_axis_wrapper.v  -  byte-stream front-end for ascon_aead_core
//
// Parses a framed protocol arriving on an AXI-Stream slave port (one byte per
// beat) and emits the result on an AXI-Stream master port.
//
// Host -> FPGA frame:
//   [0]      cmd        0x01 = encrypt, 0x02 = decrypt
//   [1..16]  key        16 bytes, byte 0 first
//   [17..32] nonce      16 bytes, byte 0 first
//   [33..34] adlen      2 bytes, big-endian
//   [35..36] msglen     2 bytes, big-endian
//   [...]    AD         adlen bytes
//   [...]    message    msglen bytes  (plaintext for enc, ciphertext for dec)
//   [...]    tag        16 bytes      (decrypt only)
//
// FPGA -> Host response:
//   encrypt: msglen ciphertext bytes, then 16 tag bytes
//   decrypt: msglen plaintext  bytes, then 1 status byte (0x01 ok / 0x00 fail)
//
// Bytes pack into the core's 16-byte blocks little-endian (first byte -> low
// byte). Partial / empty trailing blocks are zero-filled here; the core adds
// the cryptographic padding bit. With the default block counts the wrapper
// supports up to 1008 bytes of AD and 1008 bytes of message.
// ============================================================================
`default_nettype none

module ascon_axis_wrapper #(
    parameter integer AD_BLKS  = 64,
    parameter integer MSG_BLKS = 64
) (
    input  wire        clk,
    input  wire        rst_n,
    // AXI-Stream slave (host -> FPGA)
    input  wire [7:0]  s_axis_tdata,
    input  wire        s_axis_tvalid,
    output reg         s_axis_tready,
    // AXI-Stream master (FPGA -> host)
    output reg  [7:0]  m_axis_tdata,
    output reg         m_axis_tvalid,
    input  wire        m_axis_tready,
    // status
    output reg         op_busy
);
    // ---- core ----
    reg          c_start;
    reg          c_mode_dec;
    reg  [127:0] c_key, c_npub, c_rxtag;
    reg  [15:0]  c_adlen, c_msglen;
    wire         c_busy, c_done, c_tagok;
    wire [127:0] c_tagout;

    reg          ad_we, msg_we;
    reg  [5:0]   ad_waddr, msg_waddr;
    reg  [127:0] ad_wdata, msg_wdata;
    reg  [5:0]   out_raddr;
    wire [127:0] out_rdata;

    ascon_aead_core #(.AD_BLKS(AD_BLKS), .MSG_BLKS(MSG_BLKS)) u_core (
        .clk(clk), .rst_n(rst_n),
        .start(c_start), .mode_dec(c_mode_dec),
        .key(c_key), .npub(c_npub),
        .ad_len(c_adlen), .msg_len(c_msglen), .rx_tag(c_rxtag),
        .busy(c_busy), .done(c_done), .tag_out(c_tagout), .tag_ok(c_tagok),
        .ad_we(ad_we), .ad_waddr(ad_waddr), .ad_wdata(ad_wdata),
        .msg_we(msg_we), .msg_waddr(msg_waddr), .msg_wdata(msg_wdata),
        .out_raddr(out_raddr), .out_rdata(out_rdata)
    );

    // ---- block-assembly registers ----
    reg  [127:0] asm;          // block being assembled
    reg  [3:0]   bcnt;         // byte index within block (0..15)
    reg  [6:0]   blk;          // blocks written so far in this section
    reg  [6:0]   need_blk;     // blocks to write for current section
    reg  [15:0]  rxcnt;        // bytes received in current section
    reg  [15:0]  txcnt;        // bytes transmitted in data phase
    reg  [4:0]   hcnt;         // header byte counter
    reg  [3:0]   tcnt;         // tag / trailer byte counter

    wire s_hs = s_axis_tvalid & s_axis_tready;
    wire m_hs = m_axis_tvalid & m_axis_tready;
    wire [127:0] asm_next = asm | ({120'd0, s_axis_tdata} << (bcnt*8));

    // ---- FSM ----
    localparam [4:0]
        S_CMD      = 5'd0,
        S_KEY      = 5'd1,
        S_NONCE    = 5'd2,
        S_ADLEN    = 5'd3,
        S_MSGLEN   = 5'd4,
        S_AD_SETUP = 5'd5,
        S_AD       = 5'd6,
        S_AD_TAIL  = 5'd7,
        S_MSG_SETUP= 5'd8,
        S_MSG      = 5'd9,
        S_MSG_TAIL = 5'd10,
        S_TAG      = 5'd11,
        S_RUN      = 5'd12,
        S_RUN_W    = 5'd13,
        S_OUT_ADDR = 5'd14,
        S_OUT_RD   = 5'd15,
        S_OUT_BYTE = 5'd16,
        S_TRAIL    = 5'd17;

    reg [4:0] st;

    always @(posedge clk) begin
        if (!rst_n) begin
            st            <= S_CMD;
            s_axis_tready <= 1'b0;
            m_axis_tvalid <= 1'b0;
            m_axis_tdata  <= 8'd0;
            c_start       <= 1'b0;
            ad_we         <= 1'b0;
            msg_we        <= 1'b0;
            op_busy       <= 1'b0;
            asm           <= 128'd0;
            bcnt          <= 4'd0;
            blk           <= 7'd0;
            rxcnt         <= 16'd0;
            txcnt         <= 16'd0;
            hcnt          <= 5'd0;
            tcnt          <= 4'd0;
        end else begin
            c_start <= 1'b0;
            ad_we   <= 1'b0;
            msg_we  <= 1'b0;

            case (st)
            // ---------------- header ----------------
            S_CMD: begin
                op_busy       <= 1'b0;
                m_axis_tvalid <= 1'b0;
                s_axis_tready <= 1'b1;
                if (s_hs) begin
                    c_mode_dec <= (s_axis_tdata == 8'h02);
                    op_busy    <= 1'b1;
                    hcnt       <= 5'd0;
                    st         <= S_KEY;
                end
            end
            S_KEY: begin
                s_axis_tready <= 1'b1;
                if (s_hs) begin
                    c_key[hcnt*8 +: 8] <= s_axis_tdata;
                    if (hcnt == 5'd15) begin hcnt <= 0; st <= S_NONCE; end
                    else hcnt <= hcnt + 1;
                end
            end
            S_NONCE: begin
                s_axis_tready <= 1'b1;
                if (s_hs) begin
                    c_npub[hcnt*8 +: 8] <= s_axis_tdata;
                    if (hcnt == 5'd15) begin hcnt <= 0; st <= S_ADLEN; end
                    else hcnt <= hcnt + 1;
                end
            end
            S_ADLEN: begin
                s_axis_tready <= 1'b1;
                if (s_hs) begin
                    if (hcnt == 5'd0) begin
                        c_adlen[15:8] <= s_axis_tdata; hcnt <= 1;
                    end else begin
                        c_adlen[7:0]  <= s_axis_tdata; hcnt <= 0; st <= S_MSGLEN;
                    end
                end
            end
            S_MSGLEN: begin
                s_axis_tready <= 1'b1;
                if (s_hs) begin
                    if (hcnt == 5'd0) begin
                        c_msglen[15:8] <= s_axis_tdata; hcnt <= 1;
                    end else begin
                        c_msglen[7:0]  <= s_axis_tdata; hcnt <= 0;
                        s_axis_tready  <= 1'b0;
                        st <= S_AD_SETUP;
                    end
                end
            end
            // ---------------- associated data ----------------
            S_AD_SETUP: begin
                asm   <= 128'd0; bcnt <= 4'd0; blk <= 7'd0; rxcnt <= 16'd0;
                if (c_adlen == 16'd0) begin
                    st <= S_MSG_SETUP;            // no AD blocks at all
                end else begin
                    need_blk <= c_adlen[15:4] + 7'd1;
                    st <= S_AD;
                end
            end
            S_AD: begin
                s_axis_tready <= 1'b1;
                if (s_hs) begin
                    if (bcnt == 4'd15) begin
                        ad_we    <= 1'b1;
                        ad_waddr <= blk[5:0];
                        ad_wdata <= asm_next;
                        asm      <= 128'd0;
                        bcnt     <= 4'd0;
                        blk      <= blk + 1;
                    end else begin
                        asm  <= asm_next;
                        bcnt <= bcnt + 1;
                    end
                    if (rxcnt + 16'd1 == c_adlen) begin
                        s_axis_tready <= 1'b0;
                        st <= S_AD_TAIL;
                    end
                    rxcnt <= rxcnt + 16'd1;
                end
            end
            S_AD_TAIL: begin
                if (blk < need_blk) begin       // owe a partial/empty block
                    ad_we    <= 1'b1;
                    ad_waddr <= blk[5:0];
                    ad_wdata <= asm;
                    blk      <= blk + 1;
                end
                st <= S_MSG_SETUP;
            end
            // ---------------- message ----------------
            S_MSG_SETUP: begin
                asm   <= 128'd0; bcnt <= 4'd0; blk <= 7'd0; rxcnt <= 16'd0;
                need_blk <= c_msglen[15:4] + 7'd1;   // always >= 1
                if (c_msglen == 16'd0) st <= S_MSG_TAIL;
                else                   st <= S_MSG;
            end
            S_MSG: begin
                s_axis_tready <= 1'b1;
                if (s_hs) begin
                    if (bcnt == 4'd15) begin
                        msg_we    <= 1'b1;
                        msg_waddr <= blk[5:0];
                        msg_wdata <= asm_next;
                        asm       <= 128'd0;
                        bcnt      <= 4'd0;
                        blk       <= blk + 1;
                    end else begin
                        asm  <= asm_next;
                        bcnt <= bcnt + 1;
                    end
                    if (rxcnt + 16'd1 == c_msglen) begin
                        s_axis_tready <= 1'b0;
                        st <= S_MSG_TAIL;
                    end
                    rxcnt <= rxcnt + 16'd1;
                end
            end
            S_MSG_TAIL: begin
                if (blk < need_blk) begin
                    msg_we    <= 1'b1;
                    msg_waddr <= blk[5:0];
                    msg_wdata <= asm;
                    blk       <= blk + 1;
                end
                tcnt <= 4'd0;
                if (c_mode_dec) begin s_axis_tready <= 1'b1; st <= S_TAG; end
                else            st <= S_RUN;
            end
            // ---------------- tag (decrypt) ----------------
            S_TAG: begin
                s_axis_tready <= 1'b1;
                if (s_hs) begin
                    c_rxtag[tcnt*8 +: 8] <= s_axis_tdata;
                    if (tcnt == 4'd15) begin
                        s_axis_tready <= 1'b0;
                        st <= S_RUN;
                    end else tcnt <= tcnt + 1;
                end
            end
            // ---------------- run core ----------------
            S_RUN: begin
                s_axis_tready <= 1'b0;
                c_start <= 1'b1;
                st <= S_RUN_W;
            end
            S_RUN_W: if (c_done) begin
                txcnt <= 16'd0;
                tcnt  <= 4'd0;
                if (c_msglen == 16'd0) st <= S_TRAIL;   // no data bytes
                else                   st <= S_OUT_ADDR;
            end
            // ---------------- stream output data ----------------
            // out_rdata has a one-cycle read latency: set out_raddr in
            // S_OUT_ADDR, let it settle through S_OUT_RD, then out_rdata is
            // valid from S_OUT_BYTE onward (out_raddr is held constant for the
            // whole block, so out_rdata stays valid across its 16 bytes).
            S_OUT_ADDR: begin
                out_raddr <= txcnt[9:4];        // block index = txcnt>>4
                st <= S_OUT_RD;
            end
            S_OUT_RD: begin
                st <= S_OUT_BYTE;               // settle read latency
            end
            S_OUT_BYTE: begin
                m_axis_tvalid <= 1'b1;
                m_axis_tdata  <= out_rdata[(txcnt[3:0])*8 +: 8];
                if (m_hs) begin
                    m_axis_tvalid <= 1'b0;
                    if (txcnt + 16'd1 == c_msglen) begin
                        tcnt <= 4'd0;
                        st   <= S_TRAIL;
                    end else if (txcnt[3:0] == 4'd15) begin
                        txcnt <= txcnt + 16'd1;
                        st    <= S_OUT_ADDR;    // move to next block
                    end else begin
                        txcnt <= txcnt + 16'd1;
                        st    <= S_OUT_BYTE;    // next byte, same cached word
                    end
                end
            end
            // ---------------- trailer (tag or status) ----------------
            S_TRAIL: begin
                m_axis_tvalid <= 1'b1;
                if (!c_mode_dec) m_axis_tdata <= c_tagout[tcnt*8 +: 8];
                else             m_axis_tdata <= c_tagok ? 8'h01 : 8'h00;
                if (m_hs) begin
                    m_axis_tvalid <= 1'b0;
                    if (c_mode_dec)        st <= S_CMD;   // single status byte
                    else if (tcnt == 4'd15) st <= S_CMD;
                    else begin tcnt <= tcnt + 1; st <= S_TRAIL; end
                end
            end
            default: st <= S_CMD;
            endcase
        end
    end
endmodule

`default_nettype wire
