// ============================================================================
// keccakf.v  -  Keccak-f[1600] permutation (FIPS 202), one round per clock.
//
// State is a packed 1600-bit vector of 25 little-endian 64-bit lanes; lane
// n = x + 5*y occupies bits [64*n +: 64]. Asserting `start` for one cycle
// latches state_in and runs the 24 rounds; `done` pulses with state_out valid.
// ============================================================================
`default_nettype none

module keccakf (
    input  wire          clk,
    input  wire          rst_n,
    input  wire          start,
    input  wire [1599:0] state_in,
    output reg  [1599:0] state_out,
    output reg           done,
    output reg           busy
);
    function [63:0] rotl64;
        input [63:0] x;
        input integer n;
        begin
            rotl64 = (n == 0) ? x : ((x << n) | (x >> (64 - n)));
        end
    endfunction

    // round constants
    function [63:0] rc;
        input [4:0] i;
        case (i)
            5'd0 : rc = 64'h0000000000000001;  5'd1 : rc = 64'h0000000000008082;
            5'd2 : rc = 64'h800000000000808A;  5'd3 : rc = 64'h8000000080008000;
            5'd4 : rc = 64'h000000000000808B;  5'd5 : rc = 64'h0000000080000001;
            5'd6 : rc = 64'h8000000080008081;  5'd7 : rc = 64'h8000000000008009;
            5'd8 : rc = 64'h000000000000008A;  5'd9 : rc = 64'h0000000000000088;
            5'd10: rc = 64'h0000000080008009;  5'd11: rc = 64'h000000008000000A;
            5'd12: rc = 64'h000000008000808B;  5'd13: rc = 64'h800000000000008B;
            5'd14: rc = 64'h8000000000008089;  5'd15: rc = 64'h8000000000008003;
            5'd16: rc = 64'h8000000000008002;  5'd17: rc = 64'h8000000000000080;
            5'd18: rc = 64'h000000000000800A;  5'd19: rc = 64'h800000008000000A;
            5'd20: rc = 64'h8000000080008081;  5'd21: rc = 64'h8000000000008080;
            5'd22: rc = 64'h0000000080000001;  5'd23: rc = 64'h8000000080008008;
            default: rc = 64'd0;
        endcase
    endfunction

    // rho rotation offsets, indexed [x + 5*y]
    function integer rho;
        input integer idx;
        case (idx)
            0:rho=0;   1:rho=1;   2:rho=62;  3:rho=28;  4:rho=27;
            5:rho=36;  6:rho=44;  7:rho=6;   8:rho=55;  9:rho=20;
            10:rho=3;  11:rho=10; 12:rho=43; 13:rho=25; 14:rho=39;
            15:rho=41; 16:rho=45; 17:rho=15; 18:rho=21; 19:rho=8;
            20:rho=18; 21:rho=2;  22:rho=61; 23:rho=56; 24:rho=14;
            default: rho=0;
        endcase
    endfunction

    integer x, y;
    reg [63:0] A  [0:24];
    reg [63:0] B  [0:24];
    reg [63:0] C  [0:4];
    reg [63:0] D  [0:4];
    reg [63:0] na [0:24];
    reg [4:0]  rnd;

    localparam S_IDLE=2'd0, S_RUN=2'd1, S_DONE=2'd2;
    reg [1:0] st;

    integer li;
    always @(posedge clk) begin
        if (!rst_n) begin
            st <= S_IDLE; done <= 0; busy <= 0; rnd <= 0;
        end else begin
            done <= 1'b0;
            case (st)
            S_IDLE: begin
                if (start) begin
                    for (li=0; li<25; li=li+1)
                        A[li] <= state_in[64*li +: 64];
                    rnd  <= 0;
                    busy <= 1'b1;
                    st   <= S_RUN;
                end
            end
            S_RUN: begin
                // ---- theta ----
                for (x=0; x<5; x=x+1)
                    C[x] = A[x] ^ A[x+5] ^ A[x+10] ^ A[x+15] ^ A[x+20];
                for (x=0; x<5; x=x+1)
                    D[x] = C[(x+4)%5] ^ rotl64(C[(x+1)%5], 1);
                for (y=0; y<5; y=y+1)
                    for (x=0; x<5; x=x+1)
                        A[x+5*y] = A[x+5*y] ^ D[x];
                // ---- rho + pi ----
                for (y=0; y<5; y=y+1)
                    for (x=0; x<5; x=x+1)
                        B[y + 5*((2*x+3*y)%5)] = rotl64(A[x+5*y], rho(x+5*y));
                // ---- chi ----
                for (y=0; y<5; y=y+1)
                    for (x=0; x<5; x=x+1)
                        na[x+5*y] = B[x+5*y] ^ ((~B[((x+1)%5)+5*y]) & B[((x+2)%5)+5*y]);
                // ---- iota ----
                na[0] = na[0] ^ rc(rnd);

                for (li=0; li<25; li=li+1) A[li] <= na[li];

                if (rnd == 5'd23) st <= S_DONE;
                else rnd <= rnd + 5'd1;
            end
            S_DONE: begin
                for (li=0; li<25; li=li+1)
                    state_out[64*li +: 64] <= A[li];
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
