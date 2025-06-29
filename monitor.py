#streamlit run monitor.py
import streamlit as st
import pandas as pd
import matplotlib.pyplot as plt
import time
import os
from datetime import datetime

st.set_page_config(layout="wide", page_title="관리자 대시보드")
st.title("관리자 대시보드")
