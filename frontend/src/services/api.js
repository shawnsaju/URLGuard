import axios from 'axios';

const API_BASE = 'http://localhost:8000/api';

const api = axios.create({
  baseURL: API_BASE,
  headers: { 'Content-Type': 'application/json' },
  timeout: 30000,
});

export const checkURL = async (url) => {
  const response = await api.post('/check/', { url });
  return response.data;
};

export const getHistory = async () => {
  const response = await api.get('/history/');
  return response.data;
};

export const clearHistory = async () => {
  const response = await api.delete('/history/');
  return response.data;
};

export const getStats = async () => {
  const response = await api.get('/stats/');
  return response.data;
};

export default api;
