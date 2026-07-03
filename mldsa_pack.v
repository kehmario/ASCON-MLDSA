// ============================================================================
// mldsa_pack.v  -  ML-DSA (FIPS 204) polynomial bit-(un)packing, LSB-first.
//
//   dir = 0  PACK    read 256 coeffs from polymem -> bytemem
//   dir = 1  UNPACK  read bytes from bytemem     -> polymem
//
//   ptype: 0 t1(10b, raw)      1 t0(13b, 2^12 - c)
//          2 eta(3/4b, eta-c)  3 z(18/20b, gamma1 - c)   4 w1(4/6b, raw; pack)
//   flags: eta4 (eta=4 vs 2), g1_20 (gamma1=2^19 vs 2^17), g2_32 (w1 4b vs 6b)
//
// The caller loads inputs (coeffs for pack, bytes for unpack) through the write
// ports before start, and reads outputs through the registered read ports.
// ============================================================================
`default_nettype none

module mldsa_pack (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        start,
    input  wire        dir,
    input  wire [2:0]  ptype,
    input  wire        eta4,
    input  wire        g1_20,
    input  wire        g2_32,
    output reg         busy,
    output reg         done,
    output reg  [15:0] nbytes,          // number of bytes packed/consumed
    // coefficient memory
    input  wire        p_we,
    input  wire [7:0]  p_waddr,
    input  wire signed [31:0] p_wdata,
    input  wire [7:0]  p_raddr,
    output reg  signed [31:0] p_rdata,
    // byte memory
    input  wire        b_we,
    input  wire [9:0]  b_waddr,
    input  wire [7:0]  b_wdata,
    input  wire [9:0]  b_raddr,
    output reg  [7:0]  b_rdata
);
    reg signed [31:0] polymem [0:255];
    reg [7:0]         bytemem [0:1023];

    // bit width for the current type
    reg [4:0] bits;
    always @(*) begin
        case (ptype)
            3'd0: bits = 5'd10;
            3'd1: bits = 5'd13;
            3'd2: bits = eta4 ? 5'd4  : 5'd3;
            3'd3: bits = g1_20 ? 5'd20 : 5'd18;
            default: bits = g2_32 ? 5'd4 : 5'd6;   // w1
        endcase
    end
    wire [31:0] bitmask = (32'd1 << bits) - 32'd1;

    // pack transform: coeff -> packed value
    function [31:0] enc;
        input signed [31:0] c;
        reg signed [31:0] v;
        begin
            case (ptype)
                3'd0: v = c;
                3'd1: v = 32'sd4096 - c;
                3'd2: v = (eta4 ? 32'sd4 : 32'sd2) - c;
                3'd3: v = (g1_20 ? 32'sd524288 : 32'sd131072) - c;
                default: v = c;
            endcase
            enc = v & bitmask;
        end
    endfunction
    // unpack transform: packed value -> coeff
    function signed [31:0] dec;
        input [31:0] v;
        begin
            case (ptype)
                3'd0: dec = $signed(v);
                3'd1: dec = 32'sd4096 - $signed(v);
                3'd2: dec = (eta4 ? 32'sd4 : 32'sd2) - $signed(v);
                3'd3: dec = (g1_20 ? 32'sd524288 : 32'sd131072) - $signed(v);
                default: dec = $signed(v);
            endcase
        end
    endfunction

    localparam [2:0] S_IDLE=0, S_PLOAD=1, S_PDRAIN=2, S_UFILL=3, S_UEMIT=4, S_DONE=5;
    reg [2:0] st;
    reg [31:0] acc;
    reg [5:0]  bitc;
    reg [8:0]  ci;
    reg [10:0] bidx;
    reg [31:0] pv;

    always @(posedge clk) begin
        if (p_we && !busy) polymem[p_waddr] <= p_wdata;
        if (b_we && !busy) bytemem[b_waddr] <= b_wdata;
        p_rdata <= polymem[p_raddr];
        b_rdata <= bytemem[b_raddr];

        if (!rst_n) begin
            st <= S_IDLE; busy <= 0; done <= 0;
        end else begin
            done <= 1'b0;
            case (st)
            S_IDLE: if (start) begin
                busy <= 1'b1; acc <= 0; bitc <= 0; ci <= 0; bidx <= 0;
                st <= dir ? S_UFILL : S_PLOAD;
            end
            // -------- PACK --------
            S_PLOAD: begin
                pv   = enc(polymem[ci[7:0]]);
                acc  <= acc | (pv << bitc);
                bitc <= bitc + bits;
                ci   <= ci + 9'd1;
                st   <= S_PDRAIN;
            end
            S_PDRAIN: begin
                if (bitc >= 6'd8) begin
                    bytemem[bidx] <= acc[7:0];
                    acc  <= acc >> 8;
                    bitc <= bitc - 6'd8;
                    bidx <= bidx + 11'd1;
                end else if (ci == 9'd256) begin
                    nbytes <= {5'd0, bidx};
                    st <= S_DONE;
                end else st <= S_PLOAD;
            end
            // -------- UNPACK --------
            S_UFILL: begin
                if (bitc < bits) begin
                    acc  <= acc | (bytemem[bidx] << bitc);
                    bitc <= bitc + 6'd8;
                    bidx <= bidx + 11'd1;
                end else st <= S_UEMIT;
            end
            S_UEMIT: begin
                polymem[ci[7:0]] <= dec(acc & bitmask);
                acc  <= acc >> bits;
                bitc <= bitc - bits;
                ci   <= ci + 9'd1;
                if (ci == 9'd255) begin
                    nbytes <= {5'd0, bidx};
                    st <= S_DONE;
                end else st <= S_UFILL;
            end
            S_DONE: begin done <= 1'b1; busy <= 1'b0; st <= S_IDLE; end
            default: st <= S_IDLE;
            endcase
        end
    end
endmodule

`default_nettype wire
