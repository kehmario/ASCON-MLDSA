// ============================================================================
// axis_uart_tx.v  -  AXI-Stream slave -> UART transmitter (one byte per frame)
//
// 8 data bits, no parity, 1 stop bit. Accepts a byte on s_axis_tdata/tvalid
// when s_axis_tready is high, then shifts it out LSB first at the configured
// baud rate.
// ============================================================================
`default_nettype none

module axis_uart_tx #(
    parameter integer CLK_HZ = 100_000_000,
    parameter integer BAUD   = 115200
) (
    input  wire       clk,
    input  wire       rst_n,
    input  wire [7:0] s_axis_tdata,
    input  wire       s_axis_tvalid,
    output reg        s_axis_tready,
    output reg        tx              // serial out (idle high)
);
    localparam integer DIV = CLK_HZ / BAUD;

    localparam [1:0] IDLE=2'd0, START=2'd1, DATA=2'd2, STOP=2'd3;
    reg [1:0]  st;
    reg [15:0] cnt;
    reg [2:0]  bit_i;
    reg [7:0]  sh;

    always @(posedge clk) begin
        if (!rst_n) begin
            st <= IDLE; cnt <= 0; bit_i <= 0; sh <= 0;
            tx <= 1'b1; s_axis_tready <= 1'b1;
        end else begin
            case (st)
            IDLE: begin
                tx <= 1'b1;
                s_axis_tready <= 1'b1;
                if (s_axis_tvalid && s_axis_tready) begin
                    sh <= s_axis_tdata;
                    s_axis_tready <= 1'b0;
                    cnt <= DIV[15:0]-16'd1;
                    tx  <= 1'b0;             // start bit
                    st  <= START;
                end
            end
            START: begin
                if (cnt == 0) begin
                    tx    <= sh[0];
                    sh    <= {1'b0, sh[7:1]};
                    bit_i <= 0;
                    cnt   <= DIV[15:0]-16'd1;
                    st    <= DATA;
                end else cnt <= cnt - 16'd1;
            end
            DATA: begin
                if (cnt == 0) begin
                    if (bit_i == 3'd7) begin
                        tx  <= 1'b1;         // stop bit
                        cnt <= DIV[15:0]-16'd1;
                        st  <= STOP;
                    end else begin
                        tx    <= sh[0];
                        sh    <= {1'b0, sh[7:1]};
                        bit_i <= bit_i + 3'd1;
                        cnt   <= DIV[15:0]-16'd1;
                    end
                end else cnt <= cnt - 16'd1;
            end
            STOP: begin
                if (cnt == 0) begin
                    s_axis_tready <= 1'b1;
                    st <= IDLE;
                end else cnt <= cnt - 16'd1;
            end
            default: st <= IDLE;
            endcase
        end
    end
endmodule

`default_nettype wire
