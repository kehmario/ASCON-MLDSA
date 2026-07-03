// ============================================================================
// mldsa_sample.v  -  ML-DSA (FIPS 204) coefficient samplers.
//
// Drives the shared SHAKE core and applies one of four sampling rules, writing
// 256 signed coefficients into an internal poly memory (registered read port).
//
//   mode = 0  UNIFORM   RejNTTPoly, coeffs in [0,q)          (SHAKE-128)
//   mode = 1  ETA       RejBoundedPoly, coeffs in [-eta,eta]  (SHAKE-256)
//   mode = 2  GAMMA1    ExpandMask, coeffs in (-g1, g1]       (SHAKE-256)
//   mode = 3  BALL      SampleInBall, tau coeffs are +-1      (SHAKE-256)
//
// The caller writes the full SHAKE input (seed || nonce bytes, or ctilde) via
// the in_* port and sets in_len before asserting start. cfg inputs:
//   eta4  : 1 for eta=4, 0 for eta=2        (ETA mode)
//   g1_20 : 1 for gamma1=2^19, 0 for 2^17   (GAMMA1 mode)
//   tau   : number of +-1 coefficients      (BALL mode)
// ============================================================================
`default_nettype none

module mldsa_sample (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        start,
    input  wire [1:0]  mode,
    input  wire        eta4,
    input  wire        g1_20,
    input  wire [7:0]  tau,
    // SHAKE input bytes (seed||nonce or ctilde)
    input  wire        in_we,
    input  wire [11:0] in_waddr,
    input  wire [7:0]  in_wdata,
    input  wire [15:0] in_len,
    // coefficient output
    input  wire [7:0]  c_raddr,
    output reg  signed [31:0] c_rdata,
    output reg         busy,
    output reg         done
);
    localparam integer Q = 8380417;

    // ---- SHAKE core ----
    reg          sh_start;
    reg          sh_mode256;
    reg  [15:0]  sh_outlen;
    wire         sh_busy, sh_done;
    reg  [11:0]  sh_oraddr;
    wire [7:0]   sh_ordata;

    shake #(.MSG_MAX(128), .OUT_MAX(2048), .AW(12)) u_shake (
        .clk(clk), .rst_n(rst_n), .mode256(sh_mode256),
        .msg_len(in_len), .out_len(sh_outlen), .start(sh_start),
        .busy(sh_busy), .done(sh_done),
        .msg_we(in_we), .msg_waddr(in_waddr), .msg_wdata(in_wdata),
        .out_raddr(sh_oraddr), .out_rdata(sh_ordata)
    );

    reg  [7:0]  sbuf [0:2047];
    reg  signed [31:0] pa [0:255];

    always @(posedge clk) c_rdata <= pa[c_raddr];

    localparam [3:0]
        S_IDLE=4'd0, S_SHGO=4'd1, S_SHWAIT=4'd2, S_CPA=4'd3, S_CPW=4'd4, S_CPC=4'd5,
        S_U=4'd6, S_E=4'd7, S_G=4'd8, S_BZ=4'd9, S_BINIT=4'd10,
        S_BREJ=4'd11, S_BSWAP=4'd12, S_DONE=4'd13;
    reg [3:0] st;
    reg [1:0] cur_mode;

    reg [15:0] out_bytes;
    reg [15:0] cidx;      // copy index
    reg [15:0] pos;       // byte position in sbuf
    reg [8:0]  ctr;       // coeff counter / ball index i
    reg [15:0] off;       // gamma1 bit offset
    reg [63:0] signs;
    reg [7:0]  bval;

    // combinational temporaries
    reg [31:0] t, word, v;
    reg [7:0]  bb;
    reg [3:0]  nib0, nib1;
    reg signed [31:0] val0, val1;
    reg accept0, accept1, w1;
    reg [8:0] i2;
    reg [4:0] bit_cnt;
    reg [31:0] gmask;
    reg signed [31:0] gamma1;
    integer zz;

    always @(posedge clk) begin
        if (!rst_n) begin
            st <= S_IDLE; busy <= 0; done <= 0; sh_start <= 0;
        end else begin
            done     <= 1'b0;
            sh_start <= 1'b0;
            case (st)
            S_IDLE: begin
                if (start) begin
                    cur_mode <= mode;
                    busy <= 1'b1;
                    if (mode == 2'd0) begin sh_mode256 <= 1'b0; out_bytes <= 16'd2016; end
                    else if (mode == 2'd1) begin sh_mode256 <= 1'b1; out_bytes <= 16'd816; end
                    else if (mode == 2'd2) begin sh_mode256 <= 1'b1; out_bytes <= g1_20 ? 16'd648 : 16'd584; end
                    else begin sh_mode256 <= 1'b1; out_bytes <= 16'd272; end
                    st <= S_SHGO;
                end
            end
            S_SHGO: begin
                sh_outlen <= out_bytes;
                sh_start  <= 1'b1;
                st <= S_SHWAIT;
            end
            S_SHWAIT: begin
                if (sh_done) begin
                    cidx <= 0;
                    st   <= S_CPA;
                end
            end
            // ---- copy shake output into sbuf (1 byte/cycle, 2-cycle read latency) ----
            S_CPA: begin
                sh_oraddr <= cidx[11:0];
                if (cidx >= 16'd2) sbuf[(cidx - 16'd2)] <= sh_ordata;
                if (cidx == out_bytes + 16'd1) begin
                    pos <= 0; ctr <= 0; off <= 0; cidx <= 0;
                    case (cur_mode)
                        2'd0: st <= S_U;
                        2'd1: st <= S_E;
                        2'd2: st <= S_G;
                        default: st <= S_BZ;
                    endcase
                end else cidx <= cidx + 16'd1;
            end
            // ---------------- UNIFORM ----------------
            S_U: begin
                if (ctr == 9'd256) st <= S_DONE;
                else begin
                    t = (sbuf[pos[10:0]]) | (sbuf[pos[10:0]+11'd1] << 8)
                        | (sbuf[pos[10:0]+11'd2] << 16);
                    t = t & 32'h7FFFFF;
                    pos <= pos + 16'd3;
                    if (t < Q) begin
                        pa[ctr[7:0]] <= $signed(t);
                        ctr <= ctr + 9'd1;
                    end
                end
            end
            // ---------------- ETA ----------------
            S_E: begin
                if (ctr == 9'd256) st <= S_DONE;
                else begin
                    bb   = sbuf[pos[10:0]];
                    pos <= pos + 16'd1;
                    nib0 = bb[3:0];
                    nib1 = bb[7:4];
                    accept0 = eta4 ? (nib0 < 4'd9) : (nib0 < 4'd15);
                    accept1 = eta4 ? (nib1 < 4'd9) : (nib1 < 4'd15);
                    val0 = eta4 ? (32'sd4 - $signed({28'd0,nib0}))
                                : (32'sd2 - $signed({28'd0,(nib0 % 4'd5)}));
                    val1 = eta4 ? (32'sd4 - $signed({28'd0,nib1}))
                                : (32'sd2 - $signed({28'd0,(nib1 % 4'd5)}));
                    i2 = ctr + (accept0 ? 9'd1 : 9'd0);
                    w1 = accept1 && (i2 < 9'd256);
                    if (accept0) pa[ctr[7:0]] <= val0;
                    if (w1)      pa[i2[7:0]]  <= val1;
                    ctr <= i2 + (w1 ? 9'd1 : 9'd0);
                end
            end
            // ---------------- GAMMA1 ----------------
            S_G: begin
                if (ctr == 9'd256) st <= S_DONE;
                else begin
                    bit_cnt = g1_20 ? 5'd20 : 5'd18;
                    gmask   = g1_20 ? 32'hFFFFF : 32'h3FFFF;
                    gamma1  = g1_20 ? 32'sd524288 : 32'sd131072;
                    word = (sbuf[off[13:3]])            | (sbuf[off[13:3]+11'd1] << 8)
                         | (sbuf[off[13:3]+11'd2] << 16) | (sbuf[off[13:3]+11'd3] << 24);
                    v = (word >> off[2:0]) & gmask;
                    pa[ctr[7:0]] <= gamma1 - $signed(v);
                    off <= off + {11'd0, bit_cnt};
                    ctr <= ctr + 9'd1;
                end
            end
            // ---------------- BALL (SampleInBall) ----------------
            S_BZ: begin
                pa[cidx[7:0]] <= 32'sd0;
                if (cidx == 16'd255) st <= S_BINIT;
                else cidx <= cidx + 16'd1;
            end
            S_BINIT: begin
                signs <= { sbuf[7], sbuf[6], sbuf[5], sbuf[4],
                           sbuf[3], sbuf[2], sbuf[1], sbuf[0] };
                pos <= 16'd8;
                ctr <= 9'd256 - {1'b0, tau};
                st  <= S_BREJ;
            end
            S_BREJ: begin
                bb  = sbuf[pos[10:0]];
                pos <= pos + 16'd1;
                if (bb <= ctr[7:0]) begin
                    bval <= bb;
                    st   <= S_BSWAP;
                end
            end
            S_BSWAP: begin
                pa[ctr[7:0]] <= pa[bval];
                pa[bval]     <= signs[0] ? -32'sd1 : 32'sd1;
                signs <= signs >> 1;
                if (ctr == 9'd255) st <= S_DONE;
                else begin ctr <= ctr + 9'd1; st <= S_BREJ; end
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
