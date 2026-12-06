FROM ros:lyrical-ros-base@sha256:2c189bf7c3778598c7e3146caaad8a5bef6c68a35994656ba1374248e8bab65f

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3-pip \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip3 install --no-cache-dir --break-system-packages --ignore-installed -r requirements.txt

COPY robot_node.py .

RUN useradd --create-home robot
USER robot

CMD ["bash", "-c", "source /opt/ros/lyrical/setup.bash && python3 robot_node.py"]