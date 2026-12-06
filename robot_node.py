import rclpy
from rclpy.node import Node

rclpy.init()
node = Node('supply_chain_demo')
node.get_logger().info('Supply chain demo')
node.destroy_node()
rclpy.shutdown()