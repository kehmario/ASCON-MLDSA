// ============================================================================
// ascon_aead_core.v  -  Ascon-AEAD128 (NIST SP 800-232) encrypt / decrypt core
//
// Implements the full AEAD: initialization, associated-data absorption,
// plaintext/ciphertext processing, and finalization, faithfully mirroring the
// Ascon reference C (asconaead128/ref). Rate = 16 bytes (absorb x0 and x1),
// p^12 for init/finalize, p^8 for data. All byte<->word conversions use the
// little-endian convention of SP 800-232.
//
// Data is presented through small internal block memories that the wrapper
// fills (associated data, then message) and reads back (output). Each data
// block holds 16 bytes packed little-endian: word0 = data[63:0] (byte 0 in
// bits[7:0]), word1 = data[127:64]. The wrapper zero-pads the trailing partial
// block; the cryptographic 0x01 padding bit is applied here.
//
//   ad_len / msg_len : lengths in BYTES (msg_len = plaintext len for encrypt,
//                      ciphertext len for decrypt).
//   The wrapper writes (ad_len>>4)+1 AD blocks (only if ad_len>0) and
//   (msg_len>>4)+1 message blocks (always); trailing block zero-padded.
// ============================================================================
`default_nettype none

module ascon_aead_core #(
    parameter integer AD_BLKS  = 64,   // max associated-data blocks (x16 bytes)
    parameter integer MSG_BLKS = 64,   // max message blocks (x16 bytes)
    parameter integer AAW      = 6,    // ceil(log2(AD_BLKS))
    parameter integer MAW      = 6     // ceil(log2(MSG_BLKS))
) (
    input  wire         clk,
    input  wire         rst_n,

    // control
    input  wire         start,        // 1-cycle pulse to begin an operation
    input  wire         mode_dec,     // 0 = encrypt, 1 = decrypt
    input  wire [127:0] key,          // little-endian packed (byte0 in [7:0])
    input  wire [127:0] npub,         // nonce, little-endian packed
    input  wire [15:0]  ad_len,       // associated-data length (bytes)
    input  wire [15:0]  msg_len,      // plaintext/ciphertext length (bytes)
    input  wire [127:0] rx_tag,       // received tag (decrypt only), LE packed
    output reg          busy,
    output reg          done,         // 1-cycle pulse when finished
    output reg  [127:0] tag_out,      // computed tag, LE packed
    output reg          tag_ok,       // decrypt: 1 if rx_tag matches (valid @done)

    // associated-data block memory  (wrapper writes)
    input  wire             ad_we,
    input  wire [AAW-1:0]   ad_waddr,
    input  wire [127:0]     ad_wdata,
    // message block memory (plaintext for enc / ciphertext for dec; wrapper writes)
    input  wire             msg_we,
    input  wire [MAW-1:0]   msg_waddr,
    input  wire [127:0]     msg_wdata,
    // output block memory (ciphertext for enc / plaintext for dec; wrapper reads)
    input  wire [MAW-1:0]   out_raddr,
    output reg  [127:0]     out_rdata
);
    // ---- constants --------------------------------------------------------
    localparam [63:0] ASCON_IV = 64'h00001000808c0001; // Ascon-AEAD128 IV
    localparam [63:0] DSEP     = 64'h8000000000000000; // domain separation

    // ---- block memories ---------------------------------------------------
    reg [127:0] ad_buf  [0:AD_BLKS-1];
    reg [127:0] msg_buf [0:MSG_BLKS-1];
    reg [127:0] out_buf [0:MSG_BLKS-1];

    reg [AAW-1:0] ad_raddr;
    reg [MAW-1:0] msg_raddr;
    reg [127:0]   ad_rdata, msg_rdata;

    always @(posedge clk) begin
        if (ad_we)  ad_buf[ad_waddr]   <= ad_wdata;
        ad_rdata <= ad_buf[ad_raddr];
    end
    always @(posedge clk) begin
        if (msg_we) msg_buf[msg_waddr] <= msg_wdata;
        msg_rdata <= msg_buf[msg_raddr];
    end

    reg           out_we;
    reg [MAW-1:0] out_waddr;
    reg [127:0]   out_wdata;
    always @(posedge clk) begin
        if (out_we) out_buf[out_waddr] <= out_wdata;
        out_rdata <= out_buf[out_raddr];
    end

    // ---- permutation engine ----------------------------------------------
    reg          p_start;
    reg          p_full;
    reg  [319:0] p_state_in;
    wire [319:0] p_state_out;
    wire         p_done;
    wire         p_busy;

    ascon_perm u_perm (
        .clk(clk), .rst_n(rst_n),
        .start(p_start), .full(p_full),
        .state_in(p_state_in), .state_out(p_state_out),
        .done(p_done), .busy(p_busy)
    );

    // ---- working state ----------------------------------------------------
    reg [63:0] x0, x1, x2, x3, x4;
    reg [63:0] K0, K1, N0, N1;
    reg        mode_r;
    reg [15:0] adlen_r, msglen_r;

    // padding word: 0x01 at byte position i (0..7)
    function [63:0] pad64; input [3:0] i; begin pad64 = (64'd1 << (i*8)); end endfunction
    // mask keeping high (8-k) bytes, clearing low k bytes (k 0..8)
    function [63:0] keephigh; input [4:0] k; begin
        keephigh = (64'hFFFFFFFFFFFFFFFF << (k*8));
    end endfunction

    // ---- FSM --------------------------------------------------------------
    localparam [4:0]
        S_IDLE     = 5'd0,
        S_INIT_GO  = 5'd1,
        S_INIT_PW  = 5'd2,
        S_INIT_KX  = 5'd3,
        S_AD_ADDR  = 5'd4,
        S_AD_RD    = 5'd5,
        S_AD_ABS   = 5'd6,
        S_AD_GO    = 5'd7,
        S_AD_PW    = 5'd8,
        S_DSEP     = 5'd9,
        S_MSG_ADDR = 5'd10,
        S_MSG_RD   = 5'd11,
        S_MSG_ABS  = 5'd12,
        S_MSG_GO   = 5'd13,
        S_MSG_PW   = 5'd14,
        S_FIN_KX1  = 5'd15,
        S_FIN_GO   = 5'd16,
        S_FIN_PW   = 5'd17,
        S_FIN_KX2  = 5'd18,
        S_DONE     = 5'd19;

    reg [4:0]   st;
    reg [AAW:0] blk;        // current block index
    reg [AAW:0] nfull_ad;   // number of full AD blocks  (ad_len >> 4)
    reg [MAW:0] nfull_msg;  // number of full MSG blocks (msg_len >> 4)
    reg [3:0]   fin_n;      // valid bytes in final block (0..15)
    reg         have_ad;

    wire [63:0] w0_ad  = ad_rdata[63:0];
    wire [63:0] w1_ad  = ad_rdata[127:64];
    wire [63:0] w0_msg = msg_rdata[63:0];
    wire [63:0] w1_msg = msg_rdata[127:64];

    always @(posedge clk) begin
        if (!rst_n) begin
            st      <= S_IDLE;
            busy    <= 1'b0;
            done    <= 1'b0;
            tag_ok  <= 1'b0;
            p_start <= 1'b0;
            out_we  <= 1'b0;
        end else begin
            done    <= 1'b0;
            p_start <= 1'b0;
            out_we  <= 1'b0;

            case (st)
            // -----------------------------------------------------------
            S_IDLE: begin
                busy <= 1'b0;
                if (start) begin
                    busy      <= 1'b1;
                    mode_r    <= mode_dec;
                    adlen_r   <= ad_len;
                    msglen_r  <= msg_len;
                    K0 <= key[63:0];   K1 <= key[127:64];
                    N0 <= npub[63:0];  N1 <= npub[127:64];
                    nfull_ad  <= ad_len[15:4];
                    nfull_msg <= msg_len[15:4];
                    have_ad   <= (ad_len != 16'd0);
                    x0 <= ASCON_IV;
                    x1 <= key[63:0];
                    x2 <= key[127:64];
                    x3 <= npub[63:0];
                    x4 <= npub[127:64];
                    st <= S_INIT_GO;
                end
            end
            // ---- initialization permutation (p^12) --------------------
            S_INIT_GO: begin
                p_state_in <= {x0,x1,x2,x3,x4};
                p_full     <= 1'b1;
                p_start    <= 1'b1;
                st         <= S_INIT_PW;
            end
            S_INIT_PW: if (p_done) begin
                {x0,x1,x2,x3,x4} <= p_state_out;
                st <= S_INIT_KX;
            end
            S_INIT_KX: begin
                x3  <= x3 ^ K0;
                x4  <= x4 ^ K1;
                blk <= 0;
                st  <= have_ad ? S_AD_ADDR : S_DSEP;
            end
            // ---- associated data (absorb, then p^8 on every block) ----
            S_AD_ADDR: begin
                ad_raddr <= blk[AAW-1:0];
                st       <= S_AD_RD;
            end
            S_AD_RD: st <= S_AD_ABS;       // ad_rdata valid next cycle
            S_AD_ABS: begin
                if (blk != nfull_ad) begin                 // full block
                    x0 <= x0 ^ w0_ad;
                    x1 <= x1 ^ w1_ad;
                end else begin                             // final block
                    fin_n = adlen_r[3:0];
                    if (fin_n >= 4'd8) begin
                        x0 <= x0 ^ w0_ad;
                        x1 <= x1 ^ w1_ad ^ pad64(fin_n - 4'd8);
                    end else begin
                        x0 <= x0 ^ w0_ad ^ pad64(fin_n);
                    end
                end
                st <= S_AD_GO;
            end
            S_AD_GO: begin
                p_state_in <= {x0,x1,x2,x3,x4};
                p_full     <= 1'b0;                        // p^8
                p_start    <= 1'b1;
                st         <= S_AD_PW;
            end
            S_AD_PW: if (p_done) begin
                {x0,x1,x2,x3,x4} <= p_state_out;
                if (blk == nfull_ad) st <= S_DSEP;
                else begin blk <= blk + 1; st <= S_AD_ADDR; end
            end
            // ---- domain separation ------------------------------------
            S_DSEP: begin
                x4  <= x4 ^ DSEP;
                blk <= 0;
                st  <= S_MSG_ADDR;
            end
            // ---- message (plaintext for enc / ciphertext for dec) -----
            S_MSG_ADDR: begin
                msg_raddr <= blk[MAW-1:0];
                st        <= S_MSG_RD;
            end
            S_MSG_RD: st <= S_MSG_ABS;     // msg_rdata valid next cycle
            S_MSG_ABS: begin
                out_waddr <= blk[MAW-1:0];
                out_we    <= 1'b1;
                if (blk != nfull_msg) begin                // full block
                    if (!mode_r) begin                     // ENCRYPT
                        x0 <= x0 ^ w0_msg;
                        x1 <= x1 ^ w1_msg;
                        out_wdata <= {x1 ^ w1_msg, x0 ^ w0_msg};
                    end else begin                         // DECRYPT
                        out_wdata <= {x1 ^ w1_msg, x0 ^ w0_msg};
                        x0 <= w0_msg;
                        x1 <= w1_msg;
                    end
                end else begin                             // final block
                    fin_n = msglen_r[3:0];
                    if (!mode_r) begin                     // ENCRYPT (final)
                        if (fin_n >= 4'd8) begin
                            x0 <= x0 ^ w0_msg;
                            x1 <= x1 ^ w1_msg ^ pad64(fin_n - 4'd8);
                            out_wdata <= {x1 ^ w1_msg, x0 ^ w0_msg};
                        end else begin
                            x0 <= x0 ^ w0_msg ^ pad64(fin_n);
                            out_wdata <= {x1, x0 ^ w0_msg};
                        end
                    end else begin                         // DECRYPT (final)
                        if (fin_n >= 4'd8) begin
                            out_wdata <= {x1 ^ w1_msg, x0 ^ w0_msg};
                            x0 <= w0_msg;
                            x1 <= ((x1 & keephigh(fin_n - 4'd8)) | w1_msg)
                                    ^ pad64(fin_n - 4'd8);
                        end else begin
                            out_wdata <= {x1, x0 ^ w0_msg};
                            x0 <= ((x0 & keephigh(fin_n)) | w0_msg) ^ pad64(fin_n);
                        end
                    end
                end
                // final message block: no permutation -> finalize
                st <= (blk == nfull_msg) ? S_FIN_KX1 : S_MSG_GO;
            end
            S_MSG_GO: begin
                p_state_in <= {x0,x1,x2,x3,x4};
                p_full     <= 1'b0;                        // p^8
                p_start    <= 1'b1;
                st         <= S_MSG_PW;
            end
            S_MSG_PW: if (p_done) begin
                {x0,x1,x2,x3,x4} <= p_state_out;
                blk <= blk + 1;
                st  <= S_MSG_ADDR;
            end
            // ---- finalization (p^12) ----------------------------------
            S_FIN_KX1: begin
                x2 <= x2 ^ K0;
                x3 <= x3 ^ K1;
                st <= S_FIN_GO;
            end
            S_FIN_GO: begin
                p_state_in <= {x0,x1,x2,x3,x4};
                p_full     <= 1'b1;                        // p^12
                p_start    <= 1'b1;
                st         <= S_FIN_PW;
            end
            S_FIN_PW: if (p_done) begin
                {x0,x1,x2,x3,x4} <= p_state_out;
                st <= S_FIN_KX2;
            end
            S_FIN_KX2: begin
                tag_out <= {x4 ^ K1, x3 ^ K0};             // x3 then x4 (LE)
                tag_ok  <= ({x4 ^ K1, x3 ^ K0} == rx_tag);
                st      <= S_DONE;
            end
            S_DONE: begin
                done <= 1'b1;
                busy <= 1'b0;
                st   <= S_IDLE;
            end
            default: st <= S_IDLE;
            endcase
        end
    end
endmodule

`default_nettype wire
